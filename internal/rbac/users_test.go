package rbac

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/store"
)

var (
	cli   = audit.Actor{ID: audit.ActorCLI}
	admin = audit.Actor{ID: "0193a1b2-0000-7000-8000-0000000000ad", ClientIP: "10.0.0.1:443"}
	t0    = time.Unix(1_800_000_000, 0)
)

type env struct {
	t     *testing.T
	store *store.Store
	log   *audit.Log
}

func newEnv(t *testing.T) *env {
	t.Helper()
	s, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "iam.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	l, err := audit.New(bytes.Repeat([]byte{7}, 32),
		slog.New(slog.NewJSONHandler(io.Discard, nil)), func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	return &env{t: t, store: s, log: l}
}

// write runs fn in one audited write transaction.
func (e *env) write(fn func(ctx context.Context, tx *audit.Tx) error) error {
	ctx := e.t.Context()
	return e.log.Write(ctx, e.store, func(tx *audit.Tx) error { return fn(ctx, tx) })
}

func (e *env) exec(query string, args ...any) {
	e.t.Helper()
	err := e.store.Write(e.t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(e.t.Context(), query, args...)
		return err
	})
	if err != nil {
		e.t.Fatalf("%s: %v", query, err)
	}
}

func (e *env) count(query string, args ...any) int {
	e.t.Helper()
	var n int
	err := e.store.Read(e.t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(e.t.Context(), query, args...).Scan(&n)
	})
	if err != nil {
		e.t.Fatalf("%s: %v", query, err)
	}
	return n
}

func (e *env) status(sub string) string {
	e.t.Helper()
	var s string
	err := e.store.Read(e.t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(e.t.Context(), `SELECT status FROM users WHERE sub = ?`, sub).Scan(&s)
	})
	if errors.Is(err, sql.ErrNoRows) {
		return "(deleted)"
	}
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

// actions lists the audit actions in order, as "action target details".
func (e *env) actions() []string {
	e.t.Helper()
	var out []string
	err := e.store.Read(e.t.Context(), func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(e.t.Context(),
			`SELECT actor, action, target, client_ip, details FROM audit_log ORDER BY seq`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var actor, action, target, ip, details string
			if err := rows.Scan(&actor, &action, &target, &ip, &details); err != nil {
				return err
			}
			out = append(out, strings.TrimSpace(action+" "+details))
		}
		return rows.Err()
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

func (e *env) verify() {
	e.t.Helper()
	if n := int64(e.count(`SELECT count(*) FROM audit_log`)); n > 0 {
		if err := e.log.Verify(e.t.Context(), e.store, 1, n); err != nil {
			e.t.Errorf("audit chain: %v", err)
		}
	}
}

var seq byte

// seedUser inserts a user directly (no audit entry) with the given status,
// passkeys, sessions and an unused link, and grants it the named iam roles.
func (e *env) seedUser(name, status string, passkeys, sessions int, link bool, roles ...string) string {
	e.t.Helper()
	sub := uuid.NewV7().String()
	e.exec(`INSERT INTO users (sub, username, status) VALUES (?, ?, ?)`, sub, name, status)
	for range passkeys {
		seq++
		e.exec(`INSERT INTO passkeys (credential_id, user_sub, public_key, sign_count, backup_eligible, name, created_at)
		        VALUES (?, ?, x'01', 0, 0, 'key', 0)`, []byte{seq, 1}, sub)
	}
	for range sessions {
		seq++
		e.exec(`INSERT INTO sessions (id_hash, user_sub, auth_time, last_active, created_at)
		        VALUES (?, ?, 0, 0, 0)`, bytes.Repeat([]byte{seq}, 32), sub)
	}
	if link {
		seq++
		e.exec(`INSERT INTO invites (user_sub, token_hash, kind, expires_at) VALUES (?, ?, 'enroll', 0)`,
			sub, bytes.Repeat([]byte{seq}, 32))
	}
	for _, r := range roles {
		e.exec(`INSERT INTO user_roles (user_sub, role_id)
		        SELECT ?, id FROM roles WHERE client_id = 'iam' AND name = ?`, sub, r)
	}
	return sub
}

func TestValidUsername(t *testing.T) {
	for _, name := range []string{"a", "alice", "a.b_c-d", "0", "x2", strings.Repeat("z", 64)} {
		if !ValidUsername(name) {
			t.Errorf("ValidUsername(%q) = false", name)
		}
	}
	for _, name := range []string{"", strings.Repeat("z", 65), "Alice", "a b", "a@b", "a/b",
		"é", "a\x00", "ａ", "a+b", "a\n"} {
		if ValidUsername(name) {
			t.Errorf("ValidUsername(%q) = true", name)
		}
	}
}

func TestCreateUser(t *testing.T) {
	e := newEnv(t)
	var u User
	err := e.write(func(ctx context.Context, tx *audit.Tx) error {
		var err error
		u, err = CreateUser(ctx, tx, admin, "alice")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	id, err := uuid.Parse(u.Sub)
	if err != nil || id[6]>>4 != 7 || id[8]>>6 != 2 || id.String() != u.Sub {
		t.Errorf("sub %q is not a canonical UUIDv7", u.Sub)
	}
	if u.Username != "alice" || u.Status != StatusInvited || u.Description != "" {
		t.Errorf("user = %+v", u)
	}
	if got := e.status(u.Sub); got != StatusInvited {
		t.Errorf("stored status = %q", got)
	}
	var actor, action, target, ip string
	err = e.store.Read(t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(t.Context(),
			`SELECT actor, action, target, client_ip FROM audit_log`).Scan(&actor, &action, &target, &ip)
	})
	if err != nil {
		t.Fatal(err)
	}
	if actor != admin.ID || action != "user.created" || target != u.Sub || ip != admin.ClientIP {
		t.Errorf("audit entry = %q %q %q %q", actor, action, target, ip)
	}

	for _, tc := range []struct {
		name, username string
		want           error
	}{
		{"duplicate", "alice", ErrUsernameTaken},
		{"uppercase", "Alice", ErrInvalidUsername},
		{"empty", "", ErrInvalidUsername},
		{"too long", strings.Repeat("a", 65), ErrInvalidUsername},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := e.write(func(ctx context.Context, tx *audit.Tx) error {
				_, err := CreateUser(ctx, tx, admin, tc.username)
				return err
			})
			if !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
	if n := e.count(`SELECT count(*) FROM users`); n != 1 {
		t.Errorf("users = %d, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_log`); n != 1 {
		t.Errorf("audit entries = %d, want 1 (failures record nothing)", n)
	}
	e.verify()
}

// A rolled-back transaction leaves neither the user nor its audit entry.
func TestCreateUserRollsBackWithCaller(t *testing.T) {
	e := newEnv(t)
	boom := errors.New("boom")
	err := e.write(func(ctx context.Context, tx *audit.Tx) error {
		if _, err := CreateUser(ctx, tx, cli, "bob"); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if n := e.count(`SELECT count(*) FROM users`) + e.count(`SELECT count(*) FROM audit_log`); n != 0 {
		t.Errorf("rows left after rollback: %d", n)
	}
}

func TestSetDescription(t *testing.T) {
	e := newEnv(t)
	sub := e.seedUser("alice", StatusActive, 1, 0, false)
	err := e.write(func(ctx context.Context, tx *audit.Tx) error {
		return SetDescription(ctx, tx, admin, sub, "Finance, laptop + phone")
	})
	if err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM users WHERE description = 'Finance, laptop + phone'`); n != 1 {
		t.Error("description not stored")
	}
	err = e.write(func(ctx context.Context, tx *audit.Tx) error {
		return SetDescription(ctx, tx, admin, uuid.NewV7().String(), "x")
	})
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown user: err = %v, want ErrNotFound", err)
	}
	if got := e.actions(); len(got) != 1 || got[0] != "user.edited" {
		t.Errorf("audit = %q", got)
	}
}

// Every transition of the PRD §5.1 lifecycle table, and the ones it rules
// out, for a user who isn't the last admin.
func TestLifecycle(t *testing.T) {
	type op func(context.Context, *audit.Tx, audit.Actor, string) error
	for _, tc := range []struct {
		name     string
		from     string
		passkeys int
		op       op
		want     string // resulting status, "(deleted)", or the unchanged one on error
		wantErr  error
		audit    []string
	}{
		{name: "disable active", from: StatusActive, passkeys: 1, op: DisableUser,
			want: StatusDisabled, audit: []string{"user.disabled links_revoked=1", "session.ended reason=disable count=2"}},
		{name: "disable invited", from: StatusInvited, op: DisableUser,
			want: StatusDisabled, audit: []string{"user.disabled links_revoked=1", "session.ended reason=disable count=2"}},
		{name: "disable disabled", from: StatusDisabled, passkeys: 1, op: DisableUser,
			want: StatusDisabled, wantErr: ErrInvalidTransition},
		{name: "re-enable with passkey", from: StatusDisabled, passkeys: 2, op: EnableUser,
			want: StatusActive, audit: []string{"user.reenabled status=active"}},
		{name: "re-enable without passkey", from: StatusDisabled, op: EnableUser,
			want: StatusInvited, audit: []string{"user.reenabled status=invited"}},
		{name: "re-enable active", from: StatusActive, passkeys: 1, op: EnableUser,
			want: StatusActive, wantErr: ErrInvalidTransition},
		{name: "re-enable invited", from: StatusInvited, op: EnableUser,
			want: StatusInvited, wantErr: ErrInvalidTransition},
		{name: "delete active", from: StatusActive, passkeys: 1, op: DeleteUser,
			want: "(deleted)", audit: []string{"user.deleted username=u"}},
		{name: "delete invited", from: StatusInvited, op: DeleteUser,
			want: "(deleted)", audit: []string{"user.deleted username=u"}},
		{name: "delete disabled", from: StatusDisabled, passkeys: 1, op: DeleteUser,
			want: "(deleted)", audit: []string{"user.deleted username=u"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.seedUser("root", StatusActive, 1, 0, false, AdminRole) // not the last admin
			e.exec(`INSERT INTO clients (client_id) VALUES ('app')`)
			e.exec(`INSERT INTO roles (client_id, name) VALUES ('app', 'viewer')`)
			// Disabled users have no link (PRD §5.1); give the others one,
			// plus sessions, a role and passkeys.
			sub := e.seedUser("u", tc.from, tc.passkeys, 2, tc.from != StatusDisabled)
			e.exec(`INSERT INTO user_roles (user_sub, role_id) SELECT ?, id FROM roles WHERE client_id = 'app'`, sub)
			before := map[string]int{}
			for _, tbl := range []string{"passkeys", "sessions", "invites", "user_roles"} {
				before[tbl] = e.count(`SELECT count(*) FROM `+tbl+` WHERE user_sub = ?`, sub)
			}

			err := e.write(func(ctx context.Context, tx *audit.Tx) error { return tc.op(ctx, tx, admin, sub) })
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("err = %v, want %v", err, tc.wantErr)
			}
			if got := e.status(sub); got != tc.want {
				t.Errorf("status = %q, want %q", got, tc.want)
			}
			after := func(tbl string) int {
				return e.count(`SELECT count(*) FROM `+tbl+` WHERE user_sub = ?`, sub)
			}
			switch {
			case tc.wantErr != nil:
				for tbl, n := range before {
					if after(tbl) != n {
						t.Errorf("%s changed on a refused transition", tbl)
					}
				}
			case tc.want == "(deleted)":
				for tbl := range before {
					if n := after(tbl); n != 0 {
						t.Errorf("%s: %d rows left after delete", tbl, n)
					}
				}
			case tc.want == StatusDisabled:
				if after("sessions") != 0 || after("invites") != 0 {
					t.Error("disable must end sessions and revoke links")
				}
				if after("passkeys") != tc.passkeys || after("user_roles") != 1 {
					t.Error("disable must keep passkeys and roles")
				}
			default: // re-enabled
				for tbl, n := range before {
					if after(tbl) != n {
						t.Errorf("%s changed on re-enable", tbl)
					}
				}
			}
			if got := e.actions(); strings.Join(got, "|") != strings.Join(tc.audit, "|") {
				t.Errorf("audit = %q, want %q", got, tc.audit)
			}
			e.verify()
		})
	}
}

func TestLifecycleUnknownUser(t *testing.T) {
	e := newEnv(t)
	ghost := uuid.NewV7().String()
	for name, op := range map[string]func(context.Context, *audit.Tx, audit.Actor, string) error{
		"disable": DisableUser, "enable": EnableUser, "delete": DeleteUser,
	} {
		err := e.write(func(ctx context.Context, tx *audit.Tx) error { return op(ctx, tx, admin, ghost) })
		if !errors.Is(err, ErrNotFound) {
			t.Errorf("%s: err = %v, want ErrNotFound", name, err)
		}
	}
	err := e.write(func(ctx context.Context, tx *audit.Tx) error {
		return GrantRole(ctx, tx, admin, ghost, IAMClient, AdminRole)
	})
	if !errors.Is(err, ErrNotFound) {
		t.Errorf("grant: err = %v, want ErrNotFound", err)
	}
	if n := e.count(`SELECT count(*) FROM audit_log`); n != 0 {
		t.Errorf("audit entries = %d, want 0", n)
	}
}

// The last active holder of admin on iam can't be disabled, deleted or
// lose the role (PRD §5.1).
func TestLastAdmin(t *testing.T) {
	disable := func(ctx context.Context, tx *audit.Tx, sub string) error { return DisableUser(ctx, tx, admin, sub) }
	del := func(ctx context.Context, tx *audit.Tx, sub string) error { return DeleteUser(ctx, tx, admin, sub) }
	revoke := func(ctx context.Context, tx *audit.Tx, sub string) error {
		return RevokeRole(ctx, tx, admin, sub, IAMClient, AdminRole)
	}
	revokeOther := func(ctx context.Context, tx *audit.Tx, sub string) error {
		return RevokeRole(ctx, tx, admin, sub, "app", "admin")
	}
	ops := map[string]func(context.Context, *audit.Tx, string) error{
		"disable": disable, "delete": del, "revoke": revoke,
	}
	type user struct {
		status string
		admin  bool
	}
	for _, tc := range []struct {
		name   string
		target user   // the user acted on
		others []user // everyone else
		want   error  // for disable, delete and revoke alike
	}{
		{"sole active admin", user{StatusActive, true}, nil, ErrLastAdmin},
		{"other admin is invited", user{StatusActive, true},
			[]user{{StatusInvited, true}}, ErrLastAdmin},
		{"other admin is disabled", user{StatusActive, true},
			[]user{{StatusDisabled, true}}, ErrLastAdmin},
		{"others are active non-admins", user{StatusActive, true},
			[]user{{StatusActive, false}, {StatusActive, false}}, ErrLastAdmin},
		{"another active admin", user{StatusActive, true},
			[]user{{StatusActive, true}}, nil},
		// Not active, so not an "active holder": bootstrap and cleanup
		// stay possible.
		{"invited admin, no active admin", user{StatusInvited, true}, nil, nil},
		{"invited admin beside the last active one", user{StatusInvited, true},
			[]user{{StatusActive, true}}, nil},
	} {
		for opName, op := range ops {
			t.Run(tc.name+"/"+opName, func(t *testing.T) {
				e := newEnv(t)
				seed := func(name string, u user) string {
					var roles []string
					if u.admin {
						roles = []string{AdminRole}
					}
					pk := 1
					if u.status == StatusInvited {
						pk = 0
					}
					return e.seedUser(name, u.status, pk, 0, false, roles...)
				}
				sub := seed("target", tc.target)
				for i, o := range tc.others {
					seed("other"+string(rune('a'+i)), o)
				}
				err := e.write(func(ctx context.Context, tx *audit.Tx) error { return op(ctx, tx, sub) })
				if !errors.Is(err, tc.want) {
					t.Fatalf("err = %v, want %v", err, tc.want)
				}
				if tc.want != nil {
					if e.status(sub) != tc.target.status ||
						e.count(`SELECT count(*) FROM user_roles WHERE user_sub = ?`, sub) != 1 {
						t.Error("refused change modified the user")
					}
					if n := e.count(`SELECT count(*) FROM audit_log`); n != 0 {
						t.Errorf("refused change wrote %d audit entries", n)
					}
				}
				e.verify()
			})
		}
	}

	// An active admin without a passkey (an admin removed it) can't sign
	// in, so doesn't count as another admin.
	for opName, op := range ops {
		t.Run("other admin has no passkey/"+opName, func(t *testing.T) {
			e := newEnv(t)
			sub := e.seedUser("root", StatusActive, 1, 0, false, AdminRole)
			e.seedUser("bare", StatusActive, 0, 0, false, AdminRole)
			err := e.write(func(ctx context.Context, tx *audit.Tx) error { return op(ctx, tx, sub) })
			if !errors.Is(err, ErrLastAdmin) {
				t.Fatalf("err = %v, want ErrLastAdmin", err)
			}
		})
	}

	// The rule is about admin on iam only: the last admin can lose a
	// same-named role on another client.
	t.Run("other client's admin role", func(t *testing.T) {
		e := newEnv(t)
		sub := e.seedUser("root", StatusActive, 1, 0, false, AdminRole)
		e.exec(`INSERT INTO clients (client_id) VALUES ('app')`)
		e.exec(`INSERT INTO roles (client_id, name) VALUES ('app', 'admin')`)
		e.exec(`INSERT INTO user_roles (user_sub, role_id) SELECT ?, id FROM roles WHERE client_id = 'app'`, sub)
		if err := e.write(func(ctx context.Context, tx *audit.Tx) error { return revokeOther(ctx, tx, sub) }); err != nil {
			t.Fatal(err)
		}
		if got := e.actions(); len(got) != 1 || got[0] != "role.revoked client=app role=admin" {
			t.Errorf("audit = %q", got)
		}
	})

	// Two admins: either may go, but not both.
	t.Run("two admins one at a time", func(t *testing.T) {
		e := newEnv(t)
		a := e.seedUser("a", StatusActive, 1, 0, false, AdminRole)
		b := e.seedUser("b", StatusActive, 1, 0, false, AdminRole)
		if err := e.write(func(ctx context.Context, tx *audit.Tx) error { return disable(ctx, tx, a) }); err != nil {
			t.Fatalf("disable a: %v", err)
		}
		for opName, op := range ops {
			err := e.write(func(ctx context.Context, tx *audit.Tx) error { return op(ctx, tx, b) })
			if !errors.Is(err, ErrLastAdmin) {
				t.Errorf("%s b: err = %v, want ErrLastAdmin", opName, err)
			}
		}
		// Re-enabling a makes b removable again.
		if err := e.write(func(ctx context.Context, tx *audit.Tx) error { return EnableUser(ctx, tx, admin, a) }); err != nil {
			t.Fatal(err)
		}
		if err := e.write(func(ctx context.Context, tx *audit.Tx) error { return del(ctx, tx, b) }); err != nil {
			t.Errorf("delete b: %v", err)
		}
		e.verify()
	})
}

func TestGrantAndRevokeRole(t *testing.T) {
	e := newEnv(t)
	e.seedUser("root", StatusActive, 1, 0, false, AdminRole)
	sub := e.seedUser("alice", StatusInvited, 0, 0, false)
	grant := func(client, role string) error {
		return e.write(func(ctx context.Context, tx *audit.Tx) error {
			return GrantRole(ctx, tx, cli, sub, client, role)
		})
	}
	revoke := func(client, role string) error {
		return e.write(func(ctx context.Context, tx *audit.Tx) error {
			return RevokeRole(ctx, tx, cli, sub, client, role)
		})
	}
	if err := grant(IAMClient, AdminRole); err != nil {
		t.Fatal(err)
	}
	if err := grant(IAMClient, AdminRole); err != nil {
		t.Fatalf("second grant: %v", err)
	}
	if err := grant(IAMClient, "nope"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown role: err = %v", err)
	}
	if err := grant("nope", AdminRole); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown client: err = %v", err)
	}
	if err := revoke(IAMClient, AdminRole); err != nil {
		t.Fatal(err)
	}
	if err := revoke(IAMClient, AdminRole); !errors.Is(err, ErrNotFound) {
		t.Errorf("revoke unheld role: err = %v", err)
	}
	want := []string{"role.granted client=iam role=admin", "role.revoked client=iam role=admin"}
	if got := e.actions(); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("audit = %q, want %q", got, want)
	}
	e.verify()
}

func TestUserByUsername(t *testing.T) {
	e := newEnv(t)
	var bob User
	if err := e.write(func(ctx context.Context, tx *audit.Tx) (err error) {
		bob, err = CreateUser(ctx, tx, cli, "bob")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name     string
		username string
		want     User
		err      error
	}{
		{"found", "bob", bob, nil},
		{"unknown", "alice", User{}, ErrNotFound},
		{"case differs", "Bob", User{}, ErrNotFound},
		{"empty", "", User{}, ErrNotFound},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got User
			err := e.write(func(ctx context.Context, tx *audit.Tx) (err error) {
				got, err = UserByUsername(ctx, tx, tt.username)
				return err
			})
			if !errors.Is(err, tt.err) || got != tt.want {
				t.Errorf("UserByUsername(%q) = %+v, %v; want %+v, %v", tt.username, got, err, tt.want, tt.err)
			}
		})
	}
}

// IsAdmin is the per-request admin check (PRD §5.6): only an active user
// holding admin on iam passes; admin on another client doesn't count.
func TestIsAdmin(t *testing.T) {
	e := newEnv(t)
	e.exec(`INSERT INTO clients (client_id) VALUES ('app')`)
	e.exec(`INSERT INTO roles (client_id, name) VALUES ('app', 'admin')`)
	appAdmin := e.seedUser("appadmin", StatusActive, 1, 0, false)
	e.exec(`INSERT INTO user_roles (user_sub, role_id) SELECT ?, id FROM roles WHERE client_id = 'app'`, appAdmin)
	for _, tc := range []struct {
		name string
		sub  string
		want bool
	}{
		{"active admin", e.seedUser("root", StatusActive, 1, 0, false, AdminRole), true},
		{"disabled admin", e.seedUser("gone", StatusDisabled, 1, 0, false, AdminRole), false},
		{"invited admin", e.seedUser("new", StatusInvited, 0, 0, true, AdminRole), false},
		{"active non-admin", e.seedUser("user", StatusActive, 1, 0, false), false},
		{"admin on another client", appAdmin, false},
		{"unknown sub", uuid.NewV7().String(), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got bool
			err := e.store.Read(t.Context(), func(tx *sql.Tx) error {
				var err error
				got, err = IsAdmin(t.Context(), tx, tc.sub)
				return err
			})
			if err != nil || got != tc.want {
				t.Errorf("IsAdmin = %v, %v; want %v", got, err, tc.want)
			}
		})
	}
}

func TestListAndGetUser(t *testing.T) {
	e := newEnv(t)
	b := e.seedUser("bob", StatusInvited, 0, 0, false)
	e.seedUser("alice", StatusActive, 1, 0, false)
	err := e.store.Read(t.Context(), func(tx *sql.Tx) error {
		users, err := ListUsers(t.Context(), tx)
		if err != nil {
			return err
		}
		if len(users) != 2 || users[0].Username != "alice" || users[1].Username != "bob" {
			t.Errorf("ListUsers = %+v", users)
		}
		for _, u := range users {
			if u.Admin {
				t.Errorf("%s marked admin without the role", u.Username)
			}
		}
		if u, err := GetUser(t.Context(), tx, b); err != nil || u.Username != "bob" || u.Status != StatusInvited {
			t.Errorf("GetUser = %+v, %v", u, err)
		}
		if _, err := GetUser(t.Context(), tx, "nope"); !errors.Is(err, ErrNotFound) {
			t.Errorf("GetUser(unknown) = %v, want ErrNotFound", err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

// The list marks holders of admin on iam, whatever their status, and only
// them: a same-named role on another client or another iam role is not
// admin.
func TestListUsersAdmin(t *testing.T) {
	e := newEnv(t)
	e.seedUser("root", StatusActive, 1, 0, false, AdminRole)
	e.seedUser("off", StatusDisabled, 1, 0, false, AdminRole)
	e.seedUser("new", StatusInvited, 0, 0, true, AdminRole)
	e.seedUser("plain", StatusActive, 1, 0, false)
	app := e.seedUser("appadmin", StatusActive, 1, 0, false)
	e.exec(`INSERT INTO clients (client_id) VALUES ('app')`)
	e.exec(`INSERT INTO roles (client_id, name) VALUES ('app', 'admin'), ('iam', 'viewer')`)
	e.exec(`INSERT INTO user_roles (user_sub, role_id) SELECT ?, id FROM roles WHERE client_id = 'app' AND name = 'admin'`, app)
	viewer := e.seedUser("viewer", StatusActive, 1, 0, false, "viewer")
	if n := e.count(`SELECT count(*) FROM user_roles WHERE user_sub IN (?, ?)`, app, viewer); n != 2 {
		t.Fatalf("seeded %d roles, want 2", n)
	}
	var got []string
	err := e.store.Read(t.Context(), func(tx *sql.Tx) error {
		users, err := ListUsers(t.Context(), tx)
		for _, u := range users {
			if u.Admin {
				got = append(got, u.Username)
			}
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if s := strings.Join(got, " "); s != "new off root" {
		t.Errorf("admins = %q, want \"new off root\"", s)
	}
}
