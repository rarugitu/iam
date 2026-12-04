package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/rarugitu/iam/internal/audit"
)

// Redirect URI kinds (PRD §5.3, §5.4, §7): login URIs for /authorize,
// post-logout URIs for /logout.
const (
	KindLogin      = "login"
	KindPostLogout = "post_logout"
)

// maxURILength bounds a registered redirect URI; the schema enforces it too.
const maxURILength = 2048

var (
	ErrInvalidClientID    = errors.New("rbac: client_id must be 1-64 characters of a-z 0-9 . _ -, not . or ..")
	ErrInvalidRoleName    = errors.New("rbac: role name must be 1-64 characters of a-z 0-9 . _ -, not . or ..")
	ErrInvalidRedirectURI = errors.New("rbac: redirect URI must be an absolute https URI, or http on 127.0.0.1, [::1] or localhost, without user info, fragment or wildcard")
	ErrExists             = errors.New("rbac: already exists")
	ErrBuiltIn            = errors.New("rbac: the built-in client iam and its admin role can't be changed")
)

// ValidClientID reports whether id is a client_id slug: the same
// lowercase [a-z0-9._-]{1,64} rule as usernames (PRD §5.1), except "."
// and "..". It ends up in token aud claims and as a path segment of the
// admin API and UI, so it stays plain ASCII and can't be a dot segment
// (browsers resolve those, even percent-encoded, so it couldn't be
// managed).
func ValidClientID(id string) bool { return validSegment(id) }

// ValidRoleName reports whether name is a role name. Role names appear in
// the roles claim (PRD §5.5) and in admin API paths, so they follow the
// client_id rule.
func ValidRoleName(name string) bool { return validSegment(name) }

func validSegment(s string) bool { return validName(s) && s != "." && s != ".." }

// CreateClient registers a public client with an admin-chosen client_id
// (PRD §5.1, §5.4). client_id never changes afterwards: nothing renames it.
func CreateClient(ctx context.Context, tx *audit.Tx, by audit.Actor, clientID string) error {
	if !ValidClientID(clientID) {
		return ErrInvalidClientID
	}
	n, err := execCount(ctx, tx,
		`INSERT INTO clients (client_id) VALUES (?) ON CONFLICT DO NOTHING`, clientID)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrExists
	}
	return tx.Record(ctx, by, "client.created", clientID, "")
}

// DeleteClient removes a client; the schema cascades to its redirect URIs,
// roles and their assignments. The built-in client iam can't be deleted
// (PRD §5.1).
func DeleteClient(ctx context.Context, tx *audit.Tx, by audit.Actor, clientID string) error {
	if clientID == IAMClient {
		return ErrBuiltIn
	}
	var assignments int64
	if err := tx.QueryRowContext(ctx, `
		SELECT count(*) FROM user_roles ur JOIN roles r ON r.id = ur.role_id
		WHERE r.client_id = ?`, clientID).Scan(&assignments); err != nil {
		return fmt.Errorf("rbac: delete client: %w", err)
	}
	n, err := execCount(ctx, tx, `DELETE FROM clients WHERE client_id = ?`, clientID)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return tx.Record(ctx, by, "client.deleted", clientID, fmt.Sprintf("assignments_removed=%d", assignments))
}

// AddRedirectURI registers a login or post-logout redirect URI for the
// client, exactly as given (PRD §5.4, §5.7). The client iam takes none:
// /authorize rejects it (PRD §5.1).
func AddRedirectURI(ctx context.Context, tx *audit.Tx, by audit.Actor, clientID, kind, uri string) error {
	if err := checkKind(kind); err != nil {
		return err
	}
	if !ValidRedirectURI(uri) {
		return ErrInvalidRedirectURI
	}
	if err := checkClient(ctx, tx, clientID); err != nil {
		return err
	}
	n, err := execCount(ctx, tx,
		`INSERT INTO redirect_uris (client_id, kind, uri) VALUES (?, ?, ?) ON CONFLICT DO NOTHING`,
		clientID, kind, uri)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrExists
	}
	return tx.Record(ctx, by, "client.uri_added", clientID, "kind="+kind+" uri="+uri)
}

// RemoveRedirectURI unregisters a redirect URI.
func RemoveRedirectURI(ctx context.Context, tx *audit.Tx, by audit.Actor, clientID, kind, uri string) error {
	if err := checkKind(kind); err != nil {
		return err
	}
	n, err := execCount(ctx, tx,
		`DELETE FROM redirect_uris WHERE client_id = ? AND kind = ? AND uri = ?`, clientID, kind, uri)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return tx.Record(ctx, by, "client.uri_removed", clientID, "kind="+kind+" uri="+uri)
}

// RedirectURIAllowed reports whether uri matches a redirect URI of that
// kind registered for the client (see MatchRedirectURI). An unknown client
// and the client iam have none. It only reads, so it takes a plain
// transaction (a read one is fine).
func RedirectURIAllowed(ctx context.Context, tx *sql.Tx, clientID, kind, uri string) (bool, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT uri FROM redirect_uris WHERE client_id = ? AND kind = ?`, clientID, kind)
	if err != nil {
		return false, fmt.Errorf("rbac: read redirect URIs: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var registered string
		if err := rows.Scan(&registered); err != nil {
			return false, fmt.Errorf("rbac: read redirect URIs: %w", err)
		}
		if MatchRedirectURI(registered, uri, kind) {
			return true, nil
		}
	}
	if err := rows.Err(); err != nil {
		return false, fmt.Errorf("rbac: read redirect URIs: %w", err)
	}
	return false, nil
}

// ValidRedirectURI reports whether uri may be registered (PRD §5.4):
// absolute https, or http on a loopback host (127.0.0.1, [::1] and the
// discouraged localhost, RFC 8252 §7.3, §8.3); no user info, no fragment
// (RFC 6749 §3.1.2), no wildcard, no backslash (browsers rewrite it),
// a port, if any, of 0-65535, printable ASCII only. Scheme and host
// must already be lowercase, since matching compares strings exactly.
func ValidRedirectURI(uri string) bool {
	if len(uri) < 1 || len(uri) > maxURILength {
		return false
	}
	for i := range len(uri) {
		if c := uri[i]; c <= ' ' || c >= 0x7f || c == '*' || c == '#' || c == '\\' {
			return false
		}
	}
	u, err := url.Parse(uri)
	if err != nil || u.User != nil || u.Opaque != "" || u.Host == "" {
		return false
	}
	switch {
	case strings.HasPrefix(uri, "https://"):
		port := u.Port()
		return u.Hostname() != "" && u.Host == strings.ToLower(u.Host) &&
			!strings.HasSuffix(u.Host, ":") && (port == "" || validPort(port))
	case strings.HasPrefix(uri, "http://"):
		_, loopback := withoutLoopbackPort(uri)
		return loopback
	}
	return false
}

// MatchRedirectURI reports whether requested matches registered: exact
// string comparison (PRD §5.4, §5.3), except that a login URI on a
// loopback host matches with any port (or none), as RFC 8252 §7.3
// requires for native apps. Post-logout URIs must match exactly (PRD §5.3).
func MatchRedirectURI(registered, requested, kind string) bool {
	if registered == requested {
		return true
	}
	if kind != KindLogin {
		return false
	}
	r, ok := withoutLoopbackPort(registered)
	if !ok {
		return false
	}
	q, ok := withoutLoopbackPort(requested)
	return ok && r == q
}

// IsLoopback reports whether uri is a loopback redirect URI, one that the
// any-port rule covers: http on 127.0.0.1, [::1] or localhost (PRD §5.4,
// RFC 8252 §7.3). iam can't tell which program listens there, so
// /authorize always runs a passkey ceremony for these.
func IsLoopback(uri string) bool {
	_, ok := withoutLoopbackPort(uri)
	return ok
}

// loopbackHosts are the hosts of the RFC 8252 §7.3 any-port rule, in the
// exact form PRD §5.4 lists them.
var loopbackHosts = []string{"127.0.0.1", "[::1]", "localhost"}

// withoutLoopbackPort returns uri with the port removed if uri is
// http://<loopback host>[:<digits>]<rest>, where rest is empty or starts
// with /, ? or #. Anything else (user info, another host, an empty or
// non-numeric port) reports false. It works on the raw string, so the
// comparison that follows stays an exact one.
func withoutLoopbackPort(uri string) (string, bool) {
	const scheme = "http://"
	rest, ok := strings.CutPrefix(uri, scheme)
	if !ok {
		return "", false
	}
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	authority, tail := rest[:end], rest[end:]
	for _, host := range loopbackHosts {
		if authority == host {
			return uri, true
		}
		port, ok := strings.CutPrefix(authority, host+":")
		if ok && validPort(port) {
			return scheme + host + tail, true
		}
	}
	return "", false
}

// validPort reports whether s is a decimal port number, 0-65535.
func validPort(s string) bool {
	if s == "" || len(s) > 5 {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	n, _ := strconv.Atoi(s)
	return n <= 65535
}

// CreateRole adds a flat role to a client (PRD §5.1, §5.6). The client iam
// has only its built-in admin role.
func CreateRole(ctx context.Context, tx *audit.Tx, by audit.Actor, clientID, name string) error {
	if !ValidRoleName(name) {
		return ErrInvalidRoleName
	}
	if err := checkClient(ctx, tx, clientID); err != nil {
		return err
	}
	n, err := execCount(ctx, tx,
		`INSERT INTO roles (client_id, name) VALUES (?, ?) ON CONFLICT DO NOTHING`, clientID, name)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrExists
	}
	return tx.Record(ctx, by, "role.created", clientID, "role="+name)
}

// RenameRole renames a role; assignments follow it (they reference the
// role's id). The admin role on iam can't be renamed (PRD §5.1).
func RenameRole(ctx context.Context, tx *audit.Tx, by audit.Actor, clientID, name, newName string) error {
	if clientID == IAMClient {
		return ErrBuiltIn
	}
	if !ValidRoleName(newName) {
		return ErrInvalidRoleName
	}
	id, err := roleID(ctx, tx, clientID, name)
	if err != nil {
		return err
	}
	if name == newName {
		return nil
	}
	if _, err := roleID(ctx, tx, clientID, newName); err == nil {
		return ErrExists
	} else if !errors.Is(err, ErrNotFound) {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE roles SET name = ? WHERE id = ?`, newName, id); err != nil {
		return fmt.Errorf("rbac: rename role: %w", err)
	}
	return tx.Record(ctx, by, "role.renamed", clientID, "role="+name+" new_name="+newName)
}

// DeleteRole removes a role and its assignments. The admin role on iam
// can't be deleted (PRD §5.1).
func DeleteRole(ctx context.Context, tx *audit.Tx, by audit.Actor, clientID, name string) error {
	if clientID == IAMClient {
		return ErrBuiltIn
	}
	id, err := roleID(ctx, tx, clientID, name)
	if err != nil {
		return err
	}
	assignments, err := execCount(ctx, tx, `DELETE FROM user_roles WHERE role_id = ?`, id)
	if err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM roles WHERE id = ?`, id); err != nil {
		return fmt.Errorf("rbac: delete role: %w", err)
	}
	return tx.Record(ctx, by, "role.deleted", clientID,
		fmt.Sprintf("role=%s assignments_removed=%d", name, assignments))
}

// checkClient returns ErrBuiltIn for the client iam, which is only a role
// namespace (PRD §5.1), and ErrNotFound for an unknown client.
func checkClient(ctx context.Context, tx *audit.Tx, clientID string) error {
	if clientID == IAMClient {
		return ErrBuiltIn
	}
	var exists bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM clients WHERE client_id = ?)`, clientID).Scan(&exists); err != nil {
		return fmt.Errorf("rbac: read client: %w", err)
	}
	if !exists {
		return ErrNotFound
	}
	return nil
}

func checkKind(kind string) error {
	if kind != KindLogin && kind != KindPostLogout {
		return fmt.Errorf("rbac: redirect URI kind %q: %w", kind, ErrNotFound)
	}
	return nil
}

// Client is a client with its redirect URIs and roles, for the admin UI
// (PRD §5.7). Each list is sorted and never nil.
type Client struct {
	ID                     string
	RedirectURIs           []string // KindLogin
	PostLogoutRedirectURIs []string // KindPostLogout
	Roles                  []string
}

// ListClients returns every client, the built-in iam included (admins grant
// its admin role), ordered by client_id. Like ListUsers there is no paging:
// one client per app keeps the list short (PRD §5.6).
func ListClients(ctx context.Context, tx *sql.Tx) ([]Client, error) {
	clients := []Client{}
	index := map[string]int{}
	err := eachRow(ctx, tx, `SELECT client_id FROM clients ORDER BY client_id`, nil, func(rows *sql.Rows) error {
		var c Client
		if err := rows.Scan(&c.ID); err != nil {
			return err
		}
		c.RedirectURIs, c.PostLogoutRedirectURIs, c.Roles = []string{}, []string{}, []string{}
		index[c.ID] = len(clients)
		clients = append(clients, c)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("rbac: list clients: %w", err)
	}
	err = eachRow(ctx, tx, `SELECT client_id, kind, uri FROM redirect_uris ORDER BY client_id, kind, uri`, nil,
		func(rows *sql.Rows) error {
			var id, kind, uri string
			if err := rows.Scan(&id, &kind, &uri); err != nil {
				return err
			}
			c := &clients[index[id]]
			if kind == KindLogin {
				c.RedirectURIs = append(c.RedirectURIs, uri)
			} else {
				c.PostLogoutRedirectURIs = append(c.PostLogoutRedirectURIs, uri)
			}
			return nil
		})
	if err != nil {
		return nil, fmt.Errorf("rbac: list redirect URIs: %w", err)
	}
	err = eachRow(ctx, tx, `SELECT client_id, name FROM roles ORDER BY client_id, name`, nil,
		func(rows *sql.Rows) error {
			var id, name string
			if err := rows.Scan(&id, &name); err != nil {
				return err
			}
			c := &clients[index[id]]
			c.Roles = append(c.Roles, name)
			return nil
		})
	if err != nil {
		return nil, fmt.Errorf("rbac: list roles: %w", err)
	}
	return clients, nil
}

// Assignment is one role a user holds.
type Assignment struct {
	ClientID string
	Role     string
}

// UserRoles returns the roles sub holds on every client, ordered by client
// and role, for the admin user detail (PRD §5.7). An unknown user has none.
func UserRoles(ctx context.Context, tx *sql.Tx, sub string) ([]Assignment, error) {
	out := []Assignment{}
	err := eachRow(ctx, tx, `
		SELECT r.client_id, r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id
		WHERE ur.user_sub = ? ORDER BY r.client_id, r.name`, []any{sub},
		func(rows *sql.Rows) error {
			var a Assignment
			if err := rows.Scan(&a.ClientID, &a.Role); err != nil {
				return err
			}
			out = append(out, a)
			return nil
		})
	if err != nil {
		return nil, fmt.Errorf("rbac: list user roles: %w", err)
	}
	return out, nil
}

// eachRow runs query and calls fn for each row.
func eachRow(ctx context.Context, tx *sql.Tx, query string, args []any, fn func(*sql.Rows) error) error {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return err
	}
	defer rows.Close()
	for rows.Next() {
		if err := fn(rows); err != nil {
			return err
		}
	}
	return rows.Err()
}
