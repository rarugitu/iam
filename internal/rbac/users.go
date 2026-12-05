// Package rbac holds iam's identity and authorization model (PRD §5.1,
// §5.6): users and their lifecycle, clients, roles and assignments, and the
// last-admin rule that ties them together.
//
// Every change runs inside the caller's audit.Tx and appends its audit
// entry in that same transaction (PRD §5.8), so a caller can combine
// several changes (create a user, grant a role, issue a link) atomically.
package rbac

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"uuid"

	"github.com/rarugitu/iam/internal/audit"
)

// User statuses (PRD §5.1).
const (
	StatusInvited  = "invited"
	StatusActive   = "active"
	StatusDisabled = "disabled"
)

// The built-in client and role whose holders administer iam (PRD §5.1, §5.6).
const (
	IAMClient = "iam"
	AdminRole = "admin"
)

var (
	ErrNotFound          = errors.New("rbac: not found")
	ErrInvalidUsername   = errors.New("rbac: username must be 1-64 characters of a-z 0-9 . _ -")
	ErrUsernameTaken     = errors.New("rbac: username is taken")
	ErrInvalidTransition = errors.New("rbac: not allowed in the user's current status")
	ErrLastAdmin         = errors.New("rbac: the last active admin can't be disabled, deleted or lose the admin role")
)

// User is a users row. Sub and Username never change (PRD §5.1).
type User struct {
	Sub         string
	Username    string
	Status      string
	Description string
}

// ValidUsername reports whether name follows PRD §5.1: lowercase
// [a-z0-9._-]{1,64}.
func ValidUsername(name string) bool { return validName(name) }

// validName is the lowercase [a-z0-9._-]{1,64} rule shared by usernames,
// client_ids and role names.
func validName(name string) bool {
	if len(name) < 1 || len(name) > 64 {
		return false
	}
	for i := range len(name) {
		c := name[i]
		if !('a' <= c && c <= 'z' || '0' <= c && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// CreateUser adds an invited user with a new UUIDv7 sub (PRD §5.1). The
// enrollment link is issued separately, in the same transaction if the
// caller wants both.
func CreateUser(ctx context.Context, tx *audit.Tx, by audit.Actor, username string) (User, error) {
	if !ValidUsername(username) {
		return User{}, ErrInvalidUsername
	}
	// The write lock is held (BEGIN IMMEDIATE), so nobody can take the
	// name between this check and the insert.
	var taken bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM users WHERE username = ?)`, username).Scan(&taken); err != nil {
		return User{}, fmt.Errorf("rbac: create user: %w", err)
	}
	if taken {
		return User{}, ErrUsernameTaken
	}
	u := User{Sub: uuid.NewV7().String(), Username: username, Status: StatusInvited}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO users (sub, username, status) VALUES (?, ?, ?)`,
		u.Sub, u.Username, u.Status); err != nil {
		return User{}, fmt.Errorf("rbac: create user: %w", err)
	}
	if err := tx.Record(ctx, by, "user.created", u.Sub, "username="+u.Username); err != nil {
		return User{}, err
	}
	return u, nil
}

// SetDescription replaces the user's admin-editable description (PRD §5.1).
func SetDescription(ctx context.Context, tx *audit.Tx, by audit.Actor, sub, description string) error {
	n, err := execCount(ctx, tx, `UPDATE users SET description = ? WHERE sub = ?`, description, sub)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return tx.Record(ctx, by, "user.edited", sub, "")
}

// DisableUser disables an invited or active user, ends their sessions and
// revokes their unused link (PRD §5.1). The last active admin can't be
// disabled.
func DisableUser(ctx context.Context, tx *audit.Tx, by audit.Actor, sub string) error {
	u, err := getUser(ctx, tx, sub)
	if err != nil {
		return err
	}
	if u.Status == StatusDisabled {
		return ErrInvalidTransition
	}
	if err := checkNotLastAdmin(ctx, tx, sub); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE users SET status = ? WHERE sub = ?`, StatusDisabled, sub); err != nil {
		return fmt.Errorf("rbac: disable user: %w", err)
	}
	links, err := execCount(ctx, tx, `DELETE FROM invites WHERE user_sub = ?`, sub)
	if err != nil {
		return err
	}
	sessions, err := execCount(ctx, tx, `DELETE FROM sessions WHERE user_sub = ?`, sub)
	if err != nil {
		return err
	}
	if err := tx.Record(ctx, by, "user.disabled", sub, fmt.Sprintf("links_revoked=%d", links)); err != nil {
		return err
	}
	if sessions > 0 {
		return tx.Record(ctx, by, "session.ended", sub, fmt.Sprintf("reason=disable count=%d", sessions))
	}
	return nil
}

// EnableUser re-enables a disabled user: active again, or invited if the
// user has no passkey (PRD §5.1). It issues no link.
func EnableUser(ctx context.Context, tx *audit.Tx, by audit.Actor, sub string) error {
	u, err := getUser(ctx, tx, sub)
	if err != nil {
		return err
	}
	if u.Status != StatusDisabled {
		return ErrInvalidTransition
	}
	var hasPasskey bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM passkeys WHERE user_sub = ?)`, sub).Scan(&hasPasskey); err != nil {
		return fmt.Errorf("rbac: enable user: %w", err)
	}
	status := StatusInvited
	if hasPasskey {
		status = StatusActive
	}
	if _, err := tx.ExecContext(ctx, `UPDATE users SET status = ? WHERE sub = ?`, status, sub); err != nil {
		return fmt.Errorf("rbac: enable user: %w", err)
	}
	return tx.Record(ctx, by, "user.reenabled", sub, "status="+status)
}

// DeleteUser removes the user; the schema cascades to passkeys, sessions,
// links and role assignments. Audit entries naming the user stay (PRD
// §5.1, §5.8). The last active admin can't be deleted.
func DeleteUser(ctx context.Context, tx *audit.Tx, by audit.Actor, sub string) error {
	u, err := getUser(ctx, tx, sub)
	if err != nil {
		return err
	}
	if err := checkNotLastAdmin(ctx, tx, sub); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM users WHERE sub = ?`, sub); err != nil {
		return fmt.Errorf("rbac: delete user: %w", err)
	}
	return tx.Record(ctx, by, "user.deleted", sub, "username="+u.Username)
}

// GrantRole assigns the role named role of client clientID to the user
// (PRD §5.1, §5.6). Granting a role the user already holds changes nothing
// and records nothing.
func GrantRole(ctx context.Context, tx *audit.Tx, by audit.Actor, sub, clientID, role string) error {
	if _, err := getUser(ctx, tx, sub); err != nil {
		return err
	}
	roleID, err := roleID(ctx, tx, clientID, role)
	if err != nil {
		return err
	}
	n, err := execCount(ctx, tx,
		`INSERT INTO user_roles (user_sub, role_id) VALUES (?, ?) ON CONFLICT DO NOTHING`, sub, roleID)
	if err != nil || n == 0 {
		return err
	}
	return tx.Record(ctx, by, "role.granted", sub, roleDetails(clientID, role))
}

// RevokeRole removes the assignment. The last active admin can't lose
// admin on iam (PRD §5.1).
func RevokeRole(ctx context.Context, tx *audit.Tx, by audit.Actor, sub, clientID, role string) error {
	roleID, err := roleID(ctx, tx, clientID, role)
	if err != nil {
		return err
	}
	if clientID == IAMClient && role == AdminRole {
		if err := checkNotLastAdmin(ctx, tx, sub); err != nil {
			return err
		}
	}
	n, err := execCount(ctx, tx, `DELETE FROM user_roles WHERE user_sub = ? AND role_id = ?`, sub, roleID)
	if err != nil {
		return err
	}
	if n == 0 {
		return ErrNotFound
	}
	return tx.Record(ctx, by, "role.revoked", sub, roleDetails(clientID, role))
}

func roleDetails(clientID, role string) string {
	return "client=" + clientID + " role=" + role
}

func getUser(ctx context.Context, tx *audit.Tx, sub string) (User, error) {
	return GetUser(ctx, tx.Tx, sub)
}

// GetUser returns the user with that sub, or ErrNotFound. It only reads,
// so a read transaction is fine.
func GetUser(ctx context.Context, tx *sql.Tx, sub string) (User, error) {
	var u User
	err := tx.QueryRowContext(ctx,
		`SELECT sub, username, status, description FROM users WHERE sub = ?`, sub).
		Scan(&u.Sub, &u.Username, &u.Status, &u.Description)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("rbac: read user: %w", err)
	}
	return u, nil
}

func roleID(ctx context.Context, tx *audit.Tx, clientID, role string) (int64, error) {
	var id int64
	err := tx.QueryRowContext(ctx,
		`SELECT id FROM roles WHERE client_id = ? AND name = ?`, clientID, role).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, ErrNotFound
	}
	if err != nil {
		return 0, fmt.Errorf("rbac: read role: %w", err)
	}
	return id, nil
}

// checkNotLastAdmin returns ErrLastAdmin if sub is an active holder of
// admin on iam and no other active user holds it (PRD §5.1). Invited and
// disabled holders don't count: they can't sign in to administer iam.
// Neither does an active holder without a passkey, who can't sign in
// either (authn refuses to remove an active user's last passkey, but a
// database may predate that rule).
func checkNotLastAdmin(ctx context.Context, tx *audit.Tx, sub string) error {
	var isActiveAdmin bool
	var others int
	err := tx.QueryRowContext(ctx, `
		WITH active_admins AS (
			SELECT u.sub FROM users u
			JOIN user_roles ur ON ur.user_sub = u.sub
			JOIN roles r ON r.id = ur.role_id
			WHERE u.status = 'active' AND r.client_id = ? AND r.name = ?
			  AND EXISTS (SELECT 1 FROM passkeys p WHERE p.user_sub = u.sub)
		)
		SELECT EXISTS (SELECT 1 FROM active_admins WHERE sub = ?),
		       (SELECT count(*) FROM active_admins WHERE sub <> ?)`,
		IAMClient, AdminRole, sub, sub).Scan(&isActiveAdmin, &others)
	if err != nil {
		return fmt.Errorf("rbac: count admins: %w", err)
	}
	if isActiveAdmin && others == 0 {
		return ErrLastAdmin
	}
	return nil
}

// execCount runs a statement and returns the number of rows it changed.
func execCount(ctx context.Context, tx *audit.Tx, query string, args ...any) (int64, error) {
	res, err := tx.ExecContext(ctx, query, args...)
	if err != nil {
		return 0, fmt.Errorf("rbac: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("rbac: %w", err)
	}
	return n, nil
}

// UserByUsername returns the user with that username, or ErrNotFound. The
// CLI names users by username (PRD §5.2, §8).
func UserByUsername(ctx context.Context, tx *audit.Tx, username string) (User, error) {
	var u User
	err := tx.QueryRowContext(ctx,
		`SELECT sub, username, status, description FROM users WHERE username = ?`, username).
		Scan(&u.Sub, &u.Username, &u.Status, &u.Description)
	if errors.Is(err, sql.ErrNoRows) {
		return User{}, ErrNotFound
	}
	if err != nil {
		return User{}, fmt.Errorf("rbac: read user: %w", err)
	}
	return u, nil
}

// ListedUser is a user in the admin list, with whether they hold admin on
// iam, whatever their status: the list marks them (owner request).
type ListedUser struct {
	User
	Admin bool
}

// ListUsers returns every user, ordered by username, for the admin UI (PRD
// §5.7). There is no paging: the user pool is small (PRD §9 sizes it at
// 3,000).
func ListUsers(ctx context.Context, tx *sql.Tx) ([]ListedUser, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT u.sub, u.username, u.status, u.description, EXISTS (
			SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
			WHERE ur.user_sub = u.sub AND r.client_id = ? AND r.name = ?)
		FROM users u ORDER BY u.username`, IAMClient, AdminRole)
	if err != nil {
		return nil, fmt.Errorf("rbac: list users: %w", err)
	}
	defer rows.Close()
	users := []ListedUser{}
	for rows.Next() {
		var u ListedUser
		if err := rows.Scan(&u.Sub, &u.Username, &u.Status, &u.Description, &u.Admin); err != nil {
			return nil, fmt.Errorf("rbac: list users: %w", err)
		}
		users = append(users, u)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("rbac: list users: %w", err)
	}
	return users, nil
}

// IsAdmin reports whether sub is an active user holding admin on iam, the
// check every admin request makes (PRD §5.6), so a revoked role or a
// disabled user loses access on the next request.
func IsAdmin(ctx context.Context, tx *sql.Tx, sub string) (bool, error) {
	var ok bool
	err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (
			SELECT 1 FROM users u
			JOIN user_roles ur ON ur.user_sub = u.sub
			JOIN roles r ON r.id = ur.role_id
			WHERE u.sub = ? AND u.status = 'active' AND r.client_id = ? AND r.name = ?)`,
		sub, IAMClient, AdminRole).Scan(&ok)
	if err != nil {
		return false, fmt.Errorf("rbac: check admin: %w", err)
	}
	return ok, nil
}
