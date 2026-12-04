package store

import (
	"bytes"
	"database/sql"
	"path/filepath"
	"slices"
	"testing"
)

const (
	subA = "0193a1b2-0000-7000-8000-00000000000a"
	subB = "0193a1b2-0000-7000-8000-00000000000b"
)

func openSchema(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.Context(), filepath.Join(t.TempDir(), "iam.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func exec(t *testing.T, s *Store, query string, args ...any) error {
	t.Helper()
	return s.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), query, args...)
		return err
	})
}

func mustExec(t *testing.T, s *Store, query string, args ...any) {
	t.Helper()
	if err := exec(t, s, query, args...); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func count(t *testing.T, s *Store, query string, args ...any) int {
	t.Helper()
	var n int
	if err := s.db.QueryRowContext(t.Context(), query, args...).Scan(&n); err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	return n
}

func hash32(b byte) []byte { return bytes.Repeat([]byte{b}, 32) }

// kid43 is a kid-shaped string (an RFC 7638 thumbprint is 43 characters).
func kid43(c byte) string { return string(bytes.Repeat([]byte{c}, 43)) }

// seedUser inserts a user with one of everything that belongs to them.
func seedUser(t *testing.T, s *Store, sub, username string, credID byte) {
	t.Helper()
	mustExec(t, s, `INSERT INTO users (sub, username, status) VALUES (?, ?, 'active')`, sub, username)
	mustExec(t, s, `INSERT INTO passkeys (credential_id, user_sub, public_key, sign_count, backup_eligible, name, created_at)
		VALUES (?, ?, x'01', 0, 1, 'laptop', 1)`, []byte{credID}, sub)
	mustExec(t, s, `INSERT INTO invites (user_sub, token_hash, kind, expires_at) VALUES (?, ?, 'reenroll', 2)`, sub, hash32(credID))
	mustExec(t, s, `INSERT INTO sessions (id_hash, user_sub, auth_time, last_active, created_at) VALUES (?, ?, 1, 1, 1)`, hash32(credID), sub)
	mustExec(t, s, `INSERT INTO user_roles (user_sub, role_id)
		SELECT ?, id FROM roles WHERE client_id = 'iam' AND name = 'admin'`, sub)
}

func TestSchemaTables(t *testing.T) {
	s := openSchema(t)
	rows, err := s.db.QueryContext(t.Context(),
		`SELECT name FROM sqlite_schema WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var got []string
	for rows.Next() {
		var name string
		if err := rows.Scan(&name); err != nil {
			t.Fatal(err)
		}
		got = append(got, name)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	// PRD §7 tables so far; auth_codes and signing_keys arrive later in M2.
	want := []string{"audit_log", "clients", "invites", "passkeys", "redirect_uris", "roles", "sessions", "signing_keys", "user_roles", "users"}
	if !slices.Equal(got, want) {
		t.Errorf("tables = %v, want %v", got, want)
	}
	if n := count(t, s, `SELECT count(*) FROM pragma_foreign_key_check`); n != 0 {
		t.Errorf("foreign_key_check: %d violations", n)
	}
}

func TestSchemaBuiltinClient(t *testing.T) {
	s := openSchema(t)
	if n := count(t, s, `SELECT count(*) FROM clients WHERE client_id = 'iam'`); n != 1 {
		t.Errorf("client iam: %d rows, want 1", n)
	}
	if n := count(t, s, `SELECT count(*) FROM roles WHERE client_id = 'iam' AND name = 'admin'`); n != 1 {
		t.Errorf("role admin on iam: %d rows, want 1", n)
	}
	// Reopening must not seed a second copy (migrations run once).
	path := filepath.Join(t.TempDir(), "iam.db")
	for range 2 {
		s2, err := Open(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}
		n := count(t, s2, `SELECT count(*) FROM roles`)
		s2.Close()
		if n != 1 {
			t.Fatalf("roles after reopen = %d, want 1", n)
		}
	}
}

func TestSchemaDeleteUserCascades(t *testing.T) {
	s := openSchema(t)
	seedUser(t, s, subA, "alice", 0xa)
	seedUser(t, s, subB, "bob", 0xb)
	mustExec(t, s, `INSERT INTO audit_log (seq, time, actor, action, target, client_ip, details, prev_hash, hash)
		VALUES (1, 1, 'cli', 'user.created', ?, '', '', ?, ?)`, subA, hash32(0), hash32(1))

	mustExec(t, s, `DELETE FROM users WHERE sub = ?`, subA)

	for _, table := range []string{"passkeys", "invites", "sessions", "user_roles"} {
		if n := count(t, s, `SELECT count(*) FROM `+table+` WHERE user_sub = ?`, subA); n != 0 {
			t.Errorf("%s: %d rows left for deleted user", table, n)
		}
		if n := count(t, s, `SELECT count(*) FROM `+table+` WHERE user_sub = ?`, subB); n != 1 {
			t.Errorf("%s: %d rows for other user, want 1", table, n)
		}
	}
	if n := count(t, s, `SELECT count(*) FROM audit_log`); n != 1 {
		t.Errorf("audit_log: %d rows, want 1 (entries outlive users)", n)
	}
	if n := count(t, s, `SELECT count(*) FROM roles WHERE client_id = 'iam'`); n != 1 {
		t.Errorf("role admin removed with user")
	}
}

func TestSchemaDeleteClientCascades(t *testing.T) {
	s := openSchema(t)
	seedUser(t, s, subA, "alice", 0xa)
	mustExec(t, s, `INSERT INTO clients (client_id) VALUES ('app')`)
	mustExec(t, s, `INSERT INTO roles (client_id, name) VALUES ('app', 'viewer')`)
	mustExec(t, s, `INSERT INTO user_roles (user_sub, role_id) SELECT ?, id FROM roles WHERE client_id = 'app'`, subA)
	mustExec(t, s, `INSERT INTO clients (client_id) VALUES ('other')`)
	for _, c := range []string{"app", "other"} {
		mustExec(t, s, `INSERT INTO redirect_uris (client_id, kind, uri) VALUES (?, 'login', 'https://a.example/cb')`, c)
		mustExec(t, s, `INSERT INTO redirect_uris (client_id, kind, uri) VALUES (?, 'post_logout', 'https://a.example/cb')`, c)
	}

	mustExec(t, s, `DELETE FROM clients WHERE client_id = 'app'`)

	if n := count(t, s, `SELECT count(*) FROM redirect_uris WHERE client_id = 'app'`); n != 0 {
		t.Errorf("redirect URIs of deleted client: %d", n)
	}
	if n := count(t, s, `SELECT count(*) FROM redirect_uris WHERE client_id = 'other'`); n != 2 {
		t.Errorf("redirect URIs of other client: %d, want 2", n)
	}

	if n := count(t, s, `SELECT count(*) FROM roles WHERE client_id = 'app'`); n != 0 {
		t.Errorf("roles of deleted client: %d", n)
	}
	if n := count(t, s, `SELECT count(*) FROM user_roles WHERE user_sub = ?`, subA); n != 1 {
		t.Errorf("user_roles = %d, want only the iam admin assignment", n)
	}
}

func TestSchemaConstraints(t *testing.T) {
	s := openSchema(t)
	seedUser(t, s, subA, "alice", 0xa)

	ok := []struct {
		name, query string
		args        []any
	}{
		{"username all allowed characters", `INSERT INTO users (sub, username, status) VALUES (?, 'a.b_c-9', 'invited')`, []any{subB}},
		{"username 64 characters", `UPDATE users SET username = ? WHERE sub = ?`, []any{string(bytes.Repeat([]byte("z"), 64)), subB}},
		{"disabled status", `UPDATE users SET status = 'disabled' WHERE sub = ?`, []any{subB}},
		{"sign count max uint32", `UPDATE passkeys SET sign_count = 4294967295`, nil},
		{"signing key", `INSERT INTO signing_keys (kid, public_key, private_key, created_at, signs_from) VALUES (?, x'01', x'02', 10, 10)`, []any{kid43('a')}},
		{"next signing key", `INSERT INTO signing_keys (kid, public_key, private_key, created_at, signs_from) VALUES (?, x'01', x'02', 10, 20)`, []any{kid43('b')}},
	}
	for _, tc := range ok {
		t.Run("ok/"+tc.name, func(t *testing.T) {
			if err := exec(t, s, tc.query, tc.args...); err != nil {
				t.Errorf("rejected: %v", err)
			}
		})
	}

	const subC = "0193a1b2-0000-7000-8000-00000000000c"
	bad := []struct {
		name, query string
		args        []any
	}{
		{"uppercase username", `INSERT INTO users (sub, username, status) VALUES (?, 'Alice', 'invited')`, []any{subC}},
		{"username with space", `INSERT INTO users (sub, username, status) VALUES (?, 'a b', 'invited')`, []any{subC}},
		{"username with slash", `INSERT INTO users (sub, username, status) VALUES (?, 'a/b', 'invited')`, []any{subC}},
		{"username non-ASCII", `INSERT INTO users (sub, username, status) VALUES (?, 'é', 'invited')`, []any{subC}},
		{"empty username", `INSERT INTO users (sub, username, status) VALUES (?, '', 'invited')`, []any{subC}},
		{"username 65 characters", `INSERT INTO users (sub, username, status) VALUES (?, ?, 'invited')`, []any{subC, string(bytes.Repeat([]byte("z"), 65))}},
		{"duplicate username", `INSERT INTO users (sub, username, status) VALUES (?, 'alice', 'invited')`, []any{subC}},
		{"unknown status", `INSERT INTO users (sub, username, status) VALUES (?, 'carol', 'deleted')`, []any{subC}},
		{"short sub", `INSERT INTO users (sub, username, status) VALUES ('x', 'carol', 'invited')`, nil},
		{"passkey for unknown user", `INSERT INTO passkeys (credential_id, user_sub, public_key, sign_count, backup_eligible, name, created_at)
			VALUES (x'ff', ?, x'01', 0, 0, 'k', 1)`, []any{subC}},
		{"duplicate credential id", `INSERT INTO passkeys (credential_id, user_sub, public_key, sign_count, backup_eligible, name, created_at)
			VALUES (x'0a', ?, x'01', 0, 0, 'k', 1)`, []any{subA}},
		{"negative sign count", `UPDATE passkeys SET sign_count = -1`, nil},
		{"sign count above uint32", `UPDATE passkeys SET sign_count = 4294967296`, nil},
		{"text time (STRICT)", `UPDATE passkeys SET created_at = 'yesterday'`, nil},
		{"second link for a user", `INSERT INTO invites (user_sub, token_hash, kind, expires_at) VALUES (?, ?, 'enroll', 2)`, []any{subA, hash32(0xee)}},
		{"unknown link kind", `UPDATE invites SET kind = 'magic'`, nil},
		{"short token hash", `UPDATE invites SET token_hash = x'00'`, nil},
		{"short session hash", `INSERT INTO sessions (id_hash, user_sub, auth_time, last_active, created_at) VALUES (x'00', ?, 1, 1, 1)`, []any{subA}},
		{"role for unknown client", `INSERT INTO roles (client_id, name) VALUES ('nope', 'x')`, nil},
		{"duplicate role name in client", `INSERT INTO roles (client_id, name) VALUES ('iam', 'admin')`, nil},
		{"duplicate assignment", `INSERT INTO user_roles (user_sub, role_id) SELECT ?, id FROM roles WHERE name = 'admin'`, []any{subA}},
		{"assignment to unknown role", `INSERT INTO user_roles (user_sub, role_id) VALUES (?, 9999)`, []any{subA}},
		{"redirect URI for unknown client", `INSERT INTO redirect_uris (client_id, kind, uri) VALUES ('nope', 'login', 'https://a.example/cb')`, nil},
		{"redirect URI unknown kind", `INSERT INTO redirect_uris (client_id, kind, uri) VALUES ('iam', 'logout', 'https://a.example/cb')`, nil},
		{"empty redirect URI", `INSERT INTO redirect_uris (client_id, kind, uri) VALUES ('iam', 'login', '')`, nil},
		{"redirect URI too long", `INSERT INTO redirect_uris (client_id, kind, uri) VALUES ('iam', 'login', ?)`, []any{"https://a.example/" + string(bytes.Repeat([]byte("a"), 2048))}},
		{"redirect URI null", `INSERT INTO redirect_uris (client_id, kind, uri) VALUES ('iam', 'login', NULL)`, nil},
		{"short kid", `INSERT INTO signing_keys (kid, public_key, private_key, created_at, signs_from) VALUES ('k1', x'01', x'02', 1, 1)`, nil},
		{"duplicate kid", `INSERT INTO signing_keys (kid, public_key, private_key, created_at, signs_from) VALUES (?, x'01', x'02', 1, 30)`, []any{kid43('a')}},
		{"two keys signing from the same time", `INSERT INTO signing_keys (kid, public_key, private_key, created_at, signs_from) VALUES (?, x'01', x'02', 1, 10)`, []any{kid43('c')}},
		{"key signing before it is published", `INSERT INTO signing_keys (kid, public_key, private_key, created_at, signs_from) VALUES (?, x'01', x'02', 40, 39)`, []any{kid43('c')}},
		{"key without private part", `INSERT INTO signing_keys (kid, public_key, private_key, created_at, signs_from) VALUES (?, x'01', NULL, 1, 50)`, []any{kid43('c')}},
		{"audit null target", `INSERT INTO audit_log (seq, time, actor, action, target, client_ip, details, prev_hash, hash)
			VALUES (1, 1, 'cli', 'x', NULL, '', '', ?, ?)`, []any{hash32(0), hash32(1)}},
		{"audit short hash", `INSERT INTO audit_log (seq, time, actor, action, target, client_ip, details, prev_hash, hash)
			VALUES (1, 1, 'cli', 'x', '', '', '', ?, x'01')`, []any{hash32(0)}},
	}
	for _, tc := range bad {
		t.Run("bad/"+tc.name, func(t *testing.T) {
			err := exec(t, s, tc.query, tc.args...)
			if err == nil {
				t.Fatal("accepted")
			}
			t.Logf("rejected: %v", err)
		})
	}
}
