package authn

import (
	"context"
	"database/sql"
	"errors"
	"testing"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/rbac"
)

// passkey inserts a passkey for sub (no audit entry) and returns its row ID.
func (e *env) passkey(sub string, credID byte) int64 {
	e.t.Helper()
	e.exec(`INSERT INTO passkeys (credential_id, user_sub, public_key, sign_count, backup_eligible, name, created_at)
	        VALUES (?, ?, x'01', 0, 0, 'key', ?)`, []byte{credID}, sub, t0.Unix())
	return int64(e.count(`SELECT id FROM passkeys WHERE credential_id = ?`, []byte{credID}))
}

func (e *env) makeAdmin(sub string) {
	e.t.Helper()
	e.exec(`INSERT INTO user_roles (user_sub, role_id)
	        SELECT ?, id FROM roles WHERE client_id = 'iam' AND name = 'admin'`, sub)
}

func (e *env) remove(sub string, id int64) error {
	return e.write(func(ctx context.Context, tx *audit.Tx) error {
		return RemovePasskey(ctx, tx, admin, sub, id)
	})
}

func TestListPasskeys(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.user("alice", rbac.StatusActive), e.user("bob", rbac.StatusActive)
	a1, a2 := e.passkey(alice, 1), e.passkey(alice, 2)
	e.passkey(bob, 3)
	err := e.store.Read(t.Context(), func(tx *sql.Tx) error {
		keys, err := ListPasskeys(t.Context(), tx, alice)
		if err != nil {
			return err
		}
		if len(keys) != 2 || keys[0].ID != a1 || keys[1].ID != a2 || keys[0].Name != "key" || !keys[0].CreatedAt.Equal(t0) {
			t.Errorf("alice's passkeys = %+v", keys)
		}
		if keys, err := ListPasskeys(t.Context(), tx, "nobody"); err != nil || keys == nil || len(keys) != 0 {
			t.Errorf("unknown user: %v, %v; want an empty list", keys, err)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}

func TestRemovePasskey(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.user("alice", rbac.StatusActive), e.user("bob", rbac.StatusActive)
	a1, a2 := e.passkey(alice, 1), e.passkey(alice, 2)
	b1 := e.passkey(bob, 3)

	// Another user's passkey or an unknown ID: not found, nothing removed.
	for _, tc := range []struct {
		sub string
		id  int64
	}{{alice, b1}, {bob, a1}, {alice, 999}, {"nobody", a1}} {
		if err := e.remove(tc.sub, tc.id); !errors.Is(err, rbac.ErrNotFound) {
			t.Errorf("remove %v: %v, want ErrNotFound", tc, err)
		}
	}
	if n := e.count(`SELECT count(*) FROM passkeys`); n != 3 {
		t.Fatalf("%d passkeys left, want 3", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_log`); n != 0 {
		t.Errorf("refused removals wrote %d audit entries", n)
	}

	if err := e.remove(alice, a1); err != nil {
		t.Fatal(err)
	}
	// An admin may remove a non-admin user's last passkey.
	if err := e.remove(alice, a2); err != nil {
		t.Fatalf("last passkey of a non-admin: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, alice); n != 0 {
		t.Errorf("alice has %d passkeys", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_log WHERE actor = ? AND action = 'passkey.removed' AND target = ?`, admin.ID, alice); n != 2 {
		t.Errorf("%d passkey.removed entries, want 2", n)
	}
	if e.status(alice) != rbac.StatusActive {
		t.Error("removing passkeys changed the status")
	}

	// The last admin's last passkey stays (PRD §5.1): without it nobody
	// could sign in to administer iam.
	e.makeAdmin(bob)
	if err := e.remove(bob, b1); !errors.Is(err, rbac.ErrLastAdmin) {
		t.Errorf("last admin's last passkey: %v, want ErrLastAdmin", err)
	}
	// A second passkey of the last admin can go.
	b2 := e.passkey(bob, 4)
	if err := e.remove(bob, b2); err != nil {
		t.Errorf("last admin's second passkey: %v", err)
	}
	// With another admin who can sign in, the last passkey can go too.
	carol := e.user("carol", rbac.StatusActive)
	e.makeAdmin(carol)
	e.passkey(carol, 5)
	if err := e.remove(bob, b1); err != nil {
		t.Errorf("admin's last passkey beside another admin: %v", err)
	}
	e.verify()
}
