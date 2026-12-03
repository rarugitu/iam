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
	ErrInvalidClientID    = errors.New("rbac: client_id must be 1-64 characters of a-z 0-9 . _ -")
	ErrInvalidRoleName    = errors.New("rbac: role name must be 1-64 characters of a-z 0-9 . _ -")
	ErrInvalidRedirectURI = errors.New("rbac: redirect URI must be an absolute https URI, or http on 127.0.0.1, [::1] or localhost, without user info, fragment or wildcard")
	ErrExists             = errors.New("rbac: already exists")
	ErrBuiltIn            = errors.New("rbac: the built-in client iam and its admin role can't be changed")
)

// ValidClientID reports whether id is a client_id slug: the same
// lowercase [a-z0-9._-]{1,64} rule as usernames (PRD §5.1). It ends up in
// token aud claims and URLs, so it stays plain ASCII.
func ValidClientID(id string) bool { return validName(id) }

// ValidRoleName reports whether name is a role name. Role names appear in
// the roles claim (PRD §5.5), so they follow the same rule.
func ValidRoleName(name string) bool { return validName(name) }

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
