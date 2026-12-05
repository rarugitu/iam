package authn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/session"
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
		return RemovePasskey(ctx, tx, admin, sub, id, "")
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
	if n := e.count(`SELECT count(*) FROM audit_log WHERE actor = ? AND action = 'passkey.removed' AND target = ? AND details = ?`,
		admin.ID, alice, fmt.Sprintf("passkey=%d", a1)); n != 1 {
		t.Errorf("%d passkey.removed entries, want 1", n)
	}

	// An active user's last passkey stays (PRD §5.1: an active user
	// without a passkey isn't a lifecycle state; §5.2: re-enroll instead).
	// That covers the last admin too.
	e.makeAdmin(bob)
	for _, tc := range []struct {
		sub string
		id  int64
	}{{alice, a2}, {bob, b1}} {
		before := e.count(`SELECT count(*) FROM audit_log`)
		if err := e.remove(tc.sub, tc.id); !errors.Is(err, ErrLastPasskey) {
			t.Errorf("active user's last passkey: %v, want ErrLastPasskey", err)
		}
		if n := e.count(`SELECT count(*) FROM passkeys WHERE id = ?`, tc.id); n != 1 {
			t.Error("the last passkey was removed")
		}
		if n := e.count(`SELECT count(*) FROM audit_log`); n != before {
			t.Error("a refused removal was audited")
		}
	}
	// A second passkey can go, also the last admin's.
	b2 := e.passkey(bob, 4)
	if err := e.remove(bob, b2); err != nil {
		t.Errorf("last admin's second passkey: %v", err)
	}

	// A disabled user's last passkey can go: re-enabling makes them
	// invited (PRD §5.1).
	e.exec(`UPDATE users SET status = ? WHERE sub = ?`, rbac.StatusDisabled, alice)
	if err := e.remove(alice, a2); err != nil {
		t.Fatalf("disabled user's last passkey: %v", err)
	}
	if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, alice); n != 0 {
		t.Errorf("alice has %d passkeys", n)
	}
	if e.status(alice) != rbac.StatusDisabled {
		t.Error("removing passkeys changed the status")
	}
	e.verify()
}

func (e *env) add(sub string, cred *webauthn.Credential) (Passkey, error) {
	return e.addNamed(sub, cred, testPasskeyName)
}

func (e *env) addNamed(sub string, cred *webauthn.Credential, name string) (Passkey, error) {
	var k Passkey
	err := e.write(func(ctx context.Context, tx *audit.Tx) error {
		var err error
		k, err = AddPasskey(ctx, tx, audit.Actor{ID: sub, ClientIP: "10.0.0.2:443"}, t0, cred, name)
		return err
	})
	return k, err
}

func (e *env) passkeyName(id int64) string {
	e.t.Helper()
	var name string
	if err := e.store.Read(e.t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(e.t.Context(), `SELECT name FROM passkeys WHERE id = ?`, id).Scan(&name)
	}); err != nil {
		e.t.Fatal(err)
	}
	return name
}

func TestRegistrant(t *testing.T) {
	e := newEnv(t)
	alice := e.user("alice", rbac.StatusActive)
	e.passkey(alice, 1)
	e.passkey(alice, 2)
	bob := e.user("bob", rbac.StatusActive)
	e.passkey(bob, 3)
	err := e.store.Read(t.Context(), func(tx *sql.Tx) error {
		u, err := Registrant(t.Context(), tx, alice)
		if err != nil {
			return err
		}
		// Every passkey of alice's, none of bob's, goes into
		// excludeCredentials (PRD §5.2).
		if u.Sub != alice || u.Username != "alice" || len(u.Credentials) != 2 ||
			!bytes.Equal(u.Credentials[0].ID, []byte{1}) || !bytes.Equal(u.Credentials[1].ID, []byte{2}) {
			t.Errorf("registrant = %+v", u)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		status string
		want   error
	}{{rbac.StatusInvited, ErrUserNotActive}, {rbac.StatusDisabled, ErrUserNotActive}} {
		sub := e.user("u-"+tc.status, tc.status)
		err := e.store.Read(t.Context(), func(tx *sql.Tx) error {
			_, err := Registrant(t.Context(), tx, sub)
			return err
		})
		if !errors.Is(err, tc.want) {
			t.Errorf("%s user: %v, want %v", tc.status, err, tc.want)
		}
	}
	err = e.store.Read(t.Context(), func(tx *sql.Tx) error {
		_, err := Registrant(t.Context(), tx, "nobody")
		return err
	})
	if !errors.Is(err, rbac.ErrNotFound) {
		t.Errorf("unknown user: %v, want ErrNotFound", err)
	}
}

// TestAddPasskeyName: a name that fails the rename rules is refused and
// stores nothing (LANG §5.9, §6); a good one is stored trimmed.
func TestAddPasskeyName(t *testing.T) {
	e := newEnv(t)
	alice := e.user("alice", rbac.StatusActive)
	e.passkey(alice, 1)
	before := e.count(`SELECT count(*) FROM audit_log`)
	for what, name := range badPasskeyNames() {
		t.Run(what, func(t *testing.T) {
			if _, err := e.addNamed(alice, credential([]byte{2}, []byte{0xa2}, 0, true), name); !errors.Is(err, ErrInvalidPasskeyName) {
				t.Fatalf("err = %v, want ErrInvalidPasskeyName", err)
			}
			if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, alice); n != 1 {
				t.Errorf("%d passkeys, want 1", n)
			}
			if n := e.count(`SELECT count(*) FROM audit_log`); n != before {
				t.Errorf("audit grew from %d to %d", before, n)
			}
		})
	}
	k, err := e.addNamed(alice, credential([]byte{2}, []byte{0xa2}, 0, true), " Passkey ")
	if err != nil || k.Name != "Passkey" || e.passkeyName(k.ID) != "Passkey" {
		t.Errorf("added %+v (%v), want the name trimmed", k, err)
	}
}

func TestAddPasskey(t *testing.T) {
	e := newEnv(t)
	alice := e.user("alice", rbac.StatusActive)
	e.passkey(alice, 1)

	k, err := e.add(alice, credential([]byte{2}, []byte{0xa2}, 7, true))
	if err != nil {
		t.Fatal(err)
	}
	if k.Name != testPasskeyName || !k.CreatedAt.Equal(t0) || k.ID == 0 {
		t.Errorf("added %+v", k)
	}
	var sub string
	var pub []byte
	var count, be int
	if err := e.store.Read(t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(t.Context(), `SELECT user_sub, public_key, sign_count, backup_eligible FROM passkeys WHERE id = ?`, k.ID).
			Scan(&sub, &pub, &count, &be)
	}); err != nil {
		t.Fatal(err)
	}
	if sub != alice || !bytes.Equal(pub, []byte{0xa2}) || count != 7 || be != 1 {
		t.Errorf("stored %s %x %d %d", sub, pub, count, be)
	}
	if n := e.count(`SELECT count(*) FROM audit_log WHERE actor = ? AND action = 'passkey.added' AND target = ?
		AND details = ? AND client_ip = '10.0.0.2:443'`, alice, alice, fmt.Sprintf("passkey=%d", k.ID)); n != 1 {
		t.Errorf("%d passkey.added entries, want 1", n)
	}
	e.verify()
}

// PRD §5.1: at most 10 passkeys per user.
func TestAddPasskeyMax(t *testing.T) {
	e := newEnv(t)
	alice := e.user("alice", rbac.StatusActive)
	for i := 1; i < MaxPasskeys; i++ {
		e.passkey(alice, byte(i))
	}
	if _, err := e.add(alice, credential([]byte{10}, []byte{1}, 0, false)); err != nil {
		t.Fatalf("10th passkey: %v", err)
	}
	audited := e.count(`SELECT count(*) FROM audit_log`)
	if _, err := e.add(alice, credential([]byte{11}, []byte{1}, 0, false)); !errors.Is(err, ErrTooManyPasskeys) {
		t.Fatalf("11th passkey: %v, want ErrTooManyPasskeys", err)
	}
	if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, alice); n != MaxPasskeys {
		t.Errorf("alice has %d passkeys", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_log`); n != audited {
		t.Errorf("a refused add was audited")
	}
	// Other users' passkeys don't count.
	bob := e.user("bob", rbac.StatusActive)
	if _, err := e.add(bob, credential([]byte{12}, []byte{1}, 0, false)); err != nil {
		t.Errorf("bob's first: %v", err)
	}
}

func TestAddPasskeyRefused(t *testing.T) {
	e := newEnv(t)
	alice := e.user("alice", rbac.StatusActive)
	bob := e.user("bob", rbac.StatusActive)
	e.passkey(alice, 1)
	e.passkey(bob, 2)
	invited := e.user("carol", rbac.StatusInvited)
	disabled := e.user("dave", rbac.StatusDisabled)
	for _, tc := range []struct {
		name string
		sub  string
		id   byte
		want error
	}{
		{"own credential ID again", alice, 1, ErrPasskeyRegistered},
		{"another user's credential ID", alice, 2, ErrPasskeyRegistered},
		{"invited user", invited, 9, ErrUserNotActive},
		{"disabled user", disabled, 9, ErrUserNotActive},
		{"unknown user", "nobody", 9, rbac.ErrNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := e.add(tc.sub, credential([]byte{tc.id}, []byte{1}, 0, false)); !errors.Is(err, tc.want) {
				t.Errorf("err = %v, want %v", err, tc.want)
			}
		})
	}
	if n := e.count(`SELECT count(*) FROM passkeys`); n != 2 {
		t.Errorf("%d passkeys, want 2", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_log`); n != 0 {
		t.Errorf("refused adds wrote %d audit entries", n)
	}
}

func TestRenamePasskey(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.user("alice", rbac.StatusActive), e.user("bob", rbac.StatusActive)
	a1 := e.passkey(alice, 1)
	b1 := e.passkey(bob, 2)
	rename := func(sub string, id int64, name string) error {
		return e.write(func(ctx context.Context, tx *audit.Tx) error {
			return RenamePasskey(ctx, tx, audit.Actor{ID: sub}, sub, id, name)
		})
	}

	for _, tc := range []struct{ in, want string }{
		{"Laptop", "Laptop"},
		{"  YubiKey 5C\t", "YubiKey 5C"},
		{"Téléphone 📱", "Téléphone 📱"},
		{strings.Repeat("é", MaxPasskeyNameLen), strings.Repeat("é", MaxPasskeyNameLen)},
	} {
		if err := rename(alice, a1, tc.in); err != nil {
			t.Errorf("rename to %q: %v", tc.in, err)
		} else if got := e.passkeyName(a1); got != tc.want {
			t.Errorf("rename to %q stored %q, want %q", tc.in, got, tc.want)
		}
	}
	audited := e.count(`SELECT count(*) FROM audit_log WHERE actor = ? AND action = 'passkey.renamed' AND target = ? AND details = ?`,
		alice, alice, fmt.Sprintf("passkey=%d", a1))
	if audited != 4 {
		t.Errorf("%d passkey.renamed entries, want 4", audited)
	}
	// The name is free text the user chose: it stays out of the audit log.
	if n := e.count(`SELECT count(*) FROM audit_log WHERE details LIKE '%Laptop%'`); n != 0 {
		t.Error("the passkey name is in the audit details")
	}

	before := e.count(`SELECT count(*) FROM audit_log`)
	for _, name := range []string{"", "   ", strings.Repeat("a", MaxPasskeyNameLen+1), "a\nb", "a\x00b", "a\u0085b", "\xff", "\u200b", "a\u202eb", "\ufeffkey"} {
		if err := rename(alice, a1, name); !errors.Is(err, ErrInvalidPasskeyName) {
			t.Errorf("rename to %q: %v, want ErrInvalidPasskeyName", name, err)
		}
	}
	// Someone else's passkey or an unknown one: not found.
	if err := rename(alice, b1, "mine"); !errors.Is(err, rbac.ErrNotFound) {
		t.Errorf("bob's passkey: %v, want ErrNotFound", err)
	}
	if err := rename(alice, 999, "mine"); !errors.Is(err, rbac.ErrNotFound) {
		t.Errorf("unknown passkey: %v, want ErrNotFound", err)
	}
	if got := e.passkeyName(b1); got != "key" {
		t.Errorf("bob's passkey is now %q", got)
	}
	if n := e.count(`SELECT count(*) FROM audit_log`); n != before {
		t.Errorf("refused renames wrote %d audit entries", n-before)
	}
	e.verify()
}

// PRD §5.2: a user can't remove their own last passkey.
func TestRemoveOwnPasskey(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.user("alice", rbac.StatusActive), e.user("bob", rbac.StatusActive)
	a1, a2 := e.passkey(alice, 1), e.passkey(alice, 2)
	b1 := e.passkey(bob, 3)
	e.passkey(bob, 4)
	remove := func(sub string, id int64) error {
		return e.write(func(ctx context.Context, tx *audit.Tx) error {
			return RemoveOwnPasskey(ctx, tx, audit.Actor{ID: sub}, id, "")
		})
	}

	if err := remove(alice, b1); !errors.Is(err, rbac.ErrNotFound) {
		t.Errorf("bob's passkey: %v, want ErrNotFound", err)
	}
	if err := remove(alice, 999); !errors.Is(err, rbac.ErrNotFound) {
		t.Errorf("unknown passkey: %v, want ErrNotFound", err)
	}
	if err := remove(alice, a1); err != nil {
		t.Fatal(err)
	}
	if err := remove(alice, a2); !errors.Is(err, ErrLastPasskey) {
		t.Errorf("last passkey: %v, want ErrLastPasskey", err)
	}
	// Removing the last one is refused even when it isn't the last admin's.
	if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, alice); n != 1 {
		t.Errorf("alice has %d passkeys, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, bob); n != 2 {
		t.Errorf("bob has %d passkeys, want 2", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_log WHERE actor = ? AND action = 'passkey.removed' AND target = ? AND details = ?`,
		alice, alice, fmt.Sprintf("passkey=%d", a1)); n != 1 {
		t.Errorf("%d passkey.removed entries, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_log`); n != 1 {
		t.Errorf("%d audit entries, want 1", n)
	}
	e.verify()
}

// live reports whether session id is still in the database.
func (e *env) live(id string) bool {
	e.t.Helper()
	var found bool
	err := e.store.Read(e.t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(e.t.Context(), `SELECT EXISTS (SELECT 1 FROM sessions WHERE id_hash = ?)`, sha(e.t, id)).Scan(&found)
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return found
}

// sha is the id_hash stored for session ID id.
func sha(t *testing.T, id string) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(id)
	if err != nil {
		t.Fatal(err)
	}
	h := sha256.Sum256(raw)
	return h[:]
}

// PRD §5.2, §5.3: removing a passkey, by the user or an admin, ends all of
// that user's sessions except the one making the change, in the same
// transaction, audited as session.ended.
func TestRemovePasskeyEndsOtherSessions(t *testing.T) {
	for _, tc := range []struct {
		name   string
		self   bool // My passkeys (RemoveOwnPasskey) rather than admin
		keepOf string
	}{
		{"self keeps the current session", true, "alice"},
		{"own passkey through the admin path keeps the current session", false, "alice"},
		{"admin removing another user's passkey ends all of them", false, "root"},
		{"no session presented ends all of them", false, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			alice, root, bob := e.user("alice", rbac.StatusActive), e.user("root", rbac.StatusActive), e.user("bob", rbac.StatusActive)
			e.makeAdmin(root)
			a1 := e.passkey(alice, 1)
			e.passkey(alice, 2)
			own, other1, other2 := e.session(alice, t0), e.session(alice, t0), e.session(alice, t0)
			rootSess, bobSess := e.session(root, t0), e.session(bob, t0)
			keep := map[string]string{"alice": own, "root": rootSess, "": ""}[tc.keepOf]
			by := map[string]audit.Actor{"alice": {ID: alice}, "root": {ID: root}, "": admin}[tc.keepOf]
			err := e.write(func(ctx context.Context, tx *audit.Tx) error {
				if tc.self {
					return RemoveOwnPasskey(ctx, tx, by, a1, keep)
				}
				return RemovePasskey(ctx, tx, by, alice, a1, keep)
			})
			if err != nil {
				t.Fatal(err)
			}
			if e.live(other1) || e.live(other2) {
				t.Error("another session of alice survived the removal")
			}
			wantOwn, ended := tc.keepOf == "alice", 2
			if !wantOwn {
				ended = 3
			}
			if e.live(own) != wantOwn {
				t.Errorf("the current session live = %v, want %v", !wantOwn, wantOwn)
			}
			if !e.live(rootSess) || !e.live(bobSess) {
				t.Error("another user's session ended")
			}
			if n := e.count(`SELECT count(*) FROM audit_log WHERE actor = ? AND action = 'session.ended' AND target = ? AND details = ?`,
				by.ID, alice, fmt.Sprintf("reason=passkey_removed count=%d", ended)); n != 1 {
				t.Errorf("%d session.ended reason=passkey_removed count=%d entries, want 1", n, ended)
			}
			e.verify()
		})
	}
}

// A refused removal ends no session, and a removal whose transaction
// fails later leaves every session in place.
func TestRemovePasskeyRefusedKeepsSessions(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.user("alice", rbac.StatusActive), e.user("bob", rbac.StatusActive)
	a1 := e.passkey(alice, 1)
	b1 := e.passkey(bob, 2)
	e.passkey(bob, 3)
	aliceSess, bobSess := e.session(alice, t0), e.session(bob, t0)
	boom := errors.New("boom")
	for _, tc := range []struct {
		name string
		fn   func(ctx context.Context, tx *audit.Tx) error
		want error
	}{
		{"active user's last passkey", func(ctx context.Context, tx *audit.Tx) error {
			return RemovePasskey(ctx, tx, admin, alice, a1, "")
		}, ErrLastPasskey},
		{"own last passkey", func(ctx context.Context, tx *audit.Tx) error {
			return RemoveOwnPasskey(ctx, tx, audit.Actor{ID: alice}, a1, "")
		}, ErrLastPasskey},
		{"another user's passkey", func(ctx context.Context, tx *audit.Tx) error {
			return RemovePasskey(ctx, tx, admin, alice, b1, "")
		}, rbac.ErrNotFound},
		{"transaction fails after the removal", func(ctx context.Context, tx *audit.Tx) error {
			if err := RemovePasskey(ctx, tx, admin, bob, b1, ""); err != nil {
				return err
			}
			return boom
		}, boom},
	} {
		if err := e.write(tc.fn); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
		if !e.live(aliceSess) || !e.live(bobSess) {
			t.Fatalf("%s: a session ended", tc.name)
		}
	}
	if n := e.count(`SELECT count(*) FROM passkeys`); n != 3 {
		t.Errorf("%d passkeys, want 3", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_log`); n != 0 {
		t.Errorf("%d audit entries, want 0", n)
	}
}

// The session that passed the request's guard may end before the removal
// runs (another browser's removal signed it out a moment earlier). Then
// the removal is refused: a signed-out lost device must not remove a
// passkey and sign out the real user (PRD §5.2). A keep that isn't by's
// own session is refused too. Nothing changes either way.
func TestRemovePasskeyNeedsLiveKeptSession(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.user("alice", rbac.StatusActive), e.user("bob", rbac.StatusActive)
	a1 := e.passkey(alice, 1)
	e.passkey(alice, 2)
	e.passkey(alice, 3)
	current, lost := e.session(alice, t0), e.session(alice, t0)
	bobSess := e.session(bob, t0)
	e.exec(`DELETE FROM sessions WHERE user_sub = ? AND id_hash = ?`, alice, sha(e.t, lost))
	for _, tc := range []struct {
		name string
		fn   func(ctx context.Context, tx *audit.Tx) error
	}{
		{"own removal from an ended session", func(ctx context.Context, tx *audit.Tx) error {
			return RemoveOwnPasskey(ctx, tx, audit.Actor{ID: alice}, a1, lost)
		}},
		{"admin path from an ended session", func(ctx context.Context, tx *audit.Tx) error {
			return RemovePasskey(ctx, tx, audit.Actor{ID: alice}, alice, a1, lost)
		}},
		{"keeping another user's session", func(ctx context.Context, tx *audit.Tx) error {
			return RemoveOwnPasskey(ctx, tx, audit.Actor{ID: alice}, a1, bobSess)
		}},
		{"malformed session", func(ctx context.Context, tx *audit.Tx) error {
			return RemoveOwnPasskey(ctx, tx, audit.Actor{ID: alice}, a1, "x")
		}},
	} {
		if err := e.write(tc.fn); !errors.Is(err, session.ErrNoSession) {
			t.Errorf("%s: %v, want ErrNoSession", tc.name, err)
		}
		if !e.live(current) || !e.live(bobSess) {
			t.Fatalf("%s: a session ended", tc.name)
		}
		if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, alice); n != 3 {
			t.Fatalf("%s: alice has %d passkeys, want 3", tc.name, n)
		}
	}
	if n := e.count(`SELECT count(*) FROM audit_log`); n != 0 {
		t.Errorf("%d audit entries, want 0", n)
	}
}

// A self-service removal naming another user's passkey is 404 and ends no
// session.
func TestRemoveOwnPasskeyNotFoundKeepsSessions(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.user("alice", rbac.StatusActive), e.user("bob", rbac.StatusActive)
	e.passkey(alice, 1)
	e.passkey(alice, 2)
	b1 := e.passkey(bob, 3)
	e.passkey(bob, 4)
	current, other := e.session(alice, t0), e.session(alice, t0)
	bobSess := e.session(bob, t0)
	err := e.write(func(ctx context.Context, tx *audit.Tx) error {
		return RemoveOwnPasskey(ctx, tx, audit.Actor{ID: alice}, b1, current)
	})
	if !errors.Is(err, rbac.ErrNotFound) {
		t.Fatalf("%v, want ErrNotFound", err)
	}
	if !e.live(current) || !e.live(other) || !e.live(bobSess) {
		t.Error("a session ended")
	}
	if n := e.count(`SELECT count(*) FROM audit_log`); n != 0 {
		t.Errorf("%d audit entries, want 0", n)
	}
}

// credential is a verified credential with the given ID and key bytes.
func credential(id, pub []byte, signCount uint32, backupEligible bool) *webauthn.Credential {
	c := &webauthn.Credential{ID: id, PublicKey: pub}
	c.Authenticator.SignCount = signCount
	c.Flags.BackupEligible = backupEligible
	return c
}
