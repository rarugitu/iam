package authn

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/authn/authntest"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/session"
)

const testClientIP = "10.0.0.9:51000"

// fakeCred is a credential as a registration ceremony would return it. The
// key bytes are opaque to Enroll.
func fakeCred(t *testing.T, signCount uint32, backupEligible bool) *webauthn.Credential {
	t.Helper()
	id := make([]byte, 16)
	rand.Read(id)
	pub := make([]byte, 77)
	rand.Read(pub)
	c := &webauthn.Credential{ID: id, PublicKey: pub}
	c.Authenticator.SignCount = signCount
	c.Flags.BackupEligible = backupEligible
	return c
}

func (e *env) lookup(token string, now time.Time) (Link, error) {
	var l Link
	err := e.store.Read(e.t.Context(), func(tx *sql.Tx) error {
		var err error
		l, err = LookupLink(e.t.Context(), tx, now, token)
		return err
	})
	return l, err
}

func (e *env) enroll(token, sub string, cred *webauthn.Credential, now time.Time) (Link, error) {
	var l Link
	err := e.write(func(ctx context.Context, tx *audit.Tx) error {
		var err error
		l, err = Enroll(ctx, tx, testClientIP, now, token, sub, cred)
		return err
	})
	return l, err
}

// lastEntry returns the newest audit entry's actor, action, target,
// client IP and details.
func (e *env) lastEntry() []string {
	e.t.Helper()
	var f [5]string
	err := e.store.Read(e.t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(e.t.Context(),
			`SELECT actor, action, target, client_ip, details FROM audit_log ORDER BY seq DESC LIMIT 1`).
			Scan(&f[0], &f[1], &f[2], &f[3], &f[4])
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return f[:]
}

func (e *env) status(sub string) string {
	e.t.Helper()
	var s string
	err := e.store.Read(e.t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(e.t.Context(), `SELECT status FROM users WHERE sub = ?`, sub).Scan(&s)
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return s
}

// session inserts a live session for sub and returns its ID.
func (e *env) session(sub string, now time.Time) string {
	e.t.Helper()
	var id string
	err := e.store.Write(e.t.Context(), func(tx *sql.Tx) error {
		var err error
		id, err = session.Create(e.t.Context(), tx, now, sub)
		return err
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

func TestLookupLink(t *testing.T) {
	e := newEnv(t)
	alice := e.user("alice", rbac.StatusInvited)
	bob := e.user("bob", rbac.StatusActive)
	la := e.mustIssue(alice, t0)
	lb := e.mustIssue(bob, t0)

	for _, c := range []struct {
		token, sub, name, kind string
	}{
		{la.Token, alice, "alice", LinkEnroll},
		{lb.Token, bob, "bob", LinkReenroll},
	} {
		// Looking up twice works: it doesn't consume.
		for range 2 {
			l, err := e.lookup(c.token, t0.Add(time.Minute))
			if err != nil {
				t.Fatal(err)
			}
			if l != (Link{UserSub: c.sub, Username: c.name, Kind: c.kind}) {
				t.Errorf("lookup = %+v", l)
			}
		}
	}
	if n := e.count(`SELECT count(*) FROM invites`); n != 2 {
		t.Errorf("%d invites left, want 2", n)
	}
}

func TestLookupLinkInvalid(t *testing.T) {
	e := newEnv(t)
	alice := e.user("alice", rbac.StatusInvited)
	bob := e.user("bob", rbac.StatusActive)
	carol := e.user("carol", rbac.StatusActive)
	la := e.mustIssue(alice, t0)
	lb := e.mustIssue(bob, t0)
	lc := e.mustIssue(carol, t0)
	old := e.mustIssue(alice, t0)                                       // re-issue revokes la
	e.exec(`UPDATE users SET status = 'disabled' WHERE sub = ?`, carol) // bypasses link revocation

	cases := []struct {
		name  string
		token string
		now   time.Time
	}{
		{"revoked by re-issue", la.Token, t0},
		{"enroll link at 24 h", old.Token, t0.Add(EnrollLinkTTL)},
		{"re-enroll link at 1 h", lb.Token, t0.Add(ReenrollLinkTTL)},
		{"disabled user", lc.Token, t0},
		{"empty", "", t0},
		{"malformed", "not a token!", t0},
		{"unknown", strings.Repeat("A", 43), t0},
		{"padded", old.Token + "=", t0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := e.lookup(c.token, c.now); !errors.Is(err, ErrInvalidLink) {
				t.Errorf("err = %v, want ErrInvalidLink", err)
			}
		})
	}
	// One second before expiry still works.
	if _, err := e.lookup(lb.Token, t0.Add(ReenrollLinkTTL-time.Second)); err != nil {
		t.Errorf("before expiry: %v", err)
	}
}

func TestEnrollInvited(t *testing.T) {
	e := newEnv(t)
	alice := e.user("alice", rbac.StatusInvited)
	link := e.mustIssue(alice, t0)
	cred := fakeCred(t, 5, true)
	now := t0.Add(time.Hour)

	l, err := e.enroll(link.Token, alice, cred, now)
	if err != nil {
		t.Fatal(err)
	}
	if l.Kind != LinkEnroll || l.Username != "alice" {
		t.Errorf("link = %+v", l)
	}
	if s := e.status(alice); s != rbac.StatusActive {
		t.Errorf("status = %s, want active", s)
	}
	var (
		id, pub        []byte
		sub, name      string
		count, be, ctm int64
	)
	err = e.store.Read(t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(t.Context(), `
			SELECT credential_id, user_sub, public_key, sign_count, backup_eligible, name, created_at
			FROM passkeys`).Scan(&id, &sub, &pub, &count, &be, &name, &ctm)
	})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(id, cred.ID) || sub != alice || !bytes.Equal(pub, cred.PublicKey) ||
		count != 5 || be != 1 || name != DefaultPasskeyName || ctm != now.Unix() {
		t.Errorf("passkey row = %x %s %x %d %d %q %d", id, sub, pub, count, be, name, ctm)
	}
	if n := e.count(`SELECT count(*) FROM invites`); n != 0 {
		t.Errorf("link not consumed")
	}
	want := []string{alice, "user.enrolled", alice, testClientIP, "kind=enroll passkeys_removed=0"}
	if got := e.lastEntry(); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("audit = %q, want %q", got, want)
	}
	e.verify()

	// Single use: the same token again is refused and changes nothing.
	if _, err := e.enroll(link.Token, alice, fakeCred(t, 0, false), now); !errors.Is(err, ErrInvalidLink) {
		t.Errorf("reuse: err = %v, want ErrInvalidLink", err)
	}
	if n := e.count(`SELECT count(*) FROM passkeys`); n != 1 {
		t.Errorf("%d passkeys after reuse, want 1", n)
	}
}

func TestEnrollBackupNotEligible(t *testing.T) {
	e := newEnv(t)
	alice := e.user("alice", rbac.StatusInvited)
	if _, err := e.enroll(e.mustIssue(alice, t0).Token, alice, fakeCred(t, 0, false), t0); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM passkeys WHERE backup_eligible = 0 AND sign_count = 0`); n != 1 {
		t.Errorf("backup_eligible/sign_count not stored as 0")
	}
}

// Re-enrollment deletes the user's passkeys and sessions in the
// transaction that stores the new passkey (PRD §5.2), and leaves other
// users alone.
func TestEnrollReenroll(t *testing.T) {
	e := newEnv(t)
	bob := e.user("bob", rbac.StatusInvited)
	carol := e.user("carol", rbac.StatusInvited)
	if _, err := e.enroll(e.mustIssue(bob, t0).Token, bob, fakeCred(t, 0, true), t0); err != nil {
		t.Fatal(err)
	}
	if _, err := e.enroll(e.mustIssue(carol, t0).Token, carol, fakeCred(t, 0, true), t0); err != nil {
		t.Fatal(err)
	}
	e.exec(`INSERT INTO passkeys (credential_id, user_sub, public_key, sign_count, backup_eligible, name, created_at)
		VALUES (x'0102', ?, x'00', 0, 0, 'second', 0)`, bob)
	e.session(bob, t0)
	e.session(bob, t0)
	carolSession := e.session(carol, t0)

	link := e.mustIssue(bob, t0)
	if link.Kind != LinkReenroll {
		t.Fatalf("kind = %s", link.Kind)
	}
	cred := fakeCred(t, 0, true)
	if _, err := e.enroll(link.Token, bob, cred, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, bob); n != 1 {
		t.Errorf("bob has %d passkeys, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ? AND credential_id = ?`, bob, cred.ID); n != 1 {
		t.Errorf("new passkey not stored")
	}
	if n := e.count(`SELECT count(*) FROM sessions WHERE user_sub = ?`, bob); n != 0 {
		t.Errorf("bob has %d sessions, want 0", n)
	}
	if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, carol); n != 1 {
		t.Errorf("carol's passkey touched")
	}
	if n := e.count(`SELECT count(*) FROM sessions WHERE user_sub = ?`, carol); n != 1 || carolSession == "" {
		t.Errorf("carol's session touched")
	}
	if s := e.status(bob); s != rbac.StatusActive {
		t.Errorf("status = %s", s)
	}
	if n := e.count(`SELECT count(*) FROM audit_log WHERE action = 'session.ended' AND target = ? AND details = 'reason=reenroll count=2' AND actor = ?`, bob, bob); n != 1 {
		t.Errorf("session.ended reenroll not audited")
	}
	want := []string{bob, "user.enrolled", bob, testClientIP, "kind=reenroll passkeys_removed=2"}
	if got := e.lastEntry(); strings.Join(got, "|") != strings.Join(want, "|") {
		t.Errorf("audit = %q, want %q", got, want)
	}
	e.verify()
}

// Every refusal rolls back: the link stays usable and nothing else changes.
func TestEnrollRefusedRollsBack(t *testing.T) {
	e := newEnv(t)
	alice := e.user("alice", rbac.StatusInvited)
	bob := e.user("bob", rbac.StatusInvited)
	taken := fakeCred(t, 0, true)
	if _, err := e.enroll(e.mustIssue(bob, t0).Token, bob, taken, t0); err != nil {
		t.Fatal(err)
	}
	e.session(bob, t0)
	link := e.mustIssue(alice, t0)
	before := e.count(`SELECT count(*) FROM audit_log`)

	cases := []struct {
		name  string
		token string
		sub   string
		cred  *webauthn.Credential
		now   time.Time
		want  error
	}{
		{"another user's link", link.Token, bob, fakeCred(t, 0, true), t0, ErrInvalidLink},
		{"credential ID already registered", link.Token, alice, taken, t0, ErrPasskeyRegistered},
		{"expired", link.Token, alice, fakeCred(t, 0, true), t0.Add(EnrollLinkTTL), ErrInvalidLink},
		{"malformed token", "x", alice, fakeCred(t, 0, true), t0, ErrInvalidLink},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if _, err := e.enroll(c.token, c.sub, c.cred, c.now); !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if n := e.count(`SELECT count(*) FROM invites WHERE user_sub = ?`, alice); n != 1 {
				t.Errorf("link consumed by a refused enrollment")
			}
			if s := e.status(alice); s != rbac.StatusInvited {
				t.Errorf("alice is %s", s)
			}
			if n := e.count(`SELECT count(*) FROM passkeys`); n != 1 {
				t.Errorf("%d passkeys, want 1", n)
			}
			if n := e.count(`SELECT count(*) FROM sessions WHERE user_sub = ?`, bob); n != 1 {
				t.Errorf("bob's session ended")
			}
			if n := e.count(`SELECT count(*) FROM audit_log`); n != before {
				t.Errorf("audit grew from %d to %d", before, n)
			}
		})
	}
	// The link still works afterwards.
	if _, err := e.enroll(link.Token, alice, fakeCred(t, 0, true), t0); err != nil {
		t.Errorf("enroll after refusals: %v", err)
	}
}

// A link whose user was disabled behind the link's back is refused.
func TestEnrollDisabledUser(t *testing.T) {
	e := newEnv(t)
	alice := e.user("alice", rbac.StatusInvited)
	link := e.mustIssue(alice, t0)
	e.exec(`UPDATE users SET status = 'disabled' WHERE sub = ?`, alice)
	if _, err := e.enroll(link.Token, alice, fakeCred(t, 0, true), t0); !errors.Is(err, ErrInvalidLink) {
		t.Errorf("err = %v, want ErrInvalidLink", err)
	}
	if s := e.status(alice); s != rbac.StatusDisabled {
		t.Errorf("status = %s", s)
	}
}

// The whole path with a real registration ceremony: the stored public key
// is the one the authenticator created.
func TestEnrollWithCeremony(t *testing.T) {
	e := newEnv(t)
	c, _ := newCeremonies(t)
	alice := e.user("alice", rbac.StatusInvited)
	link := e.mustIssue(alice, t0)
	l, err := e.lookup(link.Token, t0)
	if err != nil {
		t.Fatal(err)
	}
	u := &User{Sub: l.UserSub, Username: l.Username}
	b := newBrowser()
	k := authntest.New(t, u.WebAuthnID())
	w := httptest.NewRecorder()
	opts, err := c.BeginRegistration(w, b.request(), u)
	if err != nil {
		t.Fatal(err)
	}
	b.store(w)
	if opts.Response.User.Name != "alice" || len(opts.Response.CredentialExcludeList) != 0 {
		t.Errorf("options user %q, %d exclusions", opts.Response.User.Name, len(opts.Response.CredentialExcludeList))
	}
	w = httptest.NewRecorder()
	cred, err := c.FinishRegistration(w, b.request(), u, k.Create(t, opts, testIssuer))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.enroll(link.Token, alice, cred, t0); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM passkeys WHERE credential_id = ? AND public_key = ?`, k.ID, cred.PublicKey); n != 1 {
		t.Errorf("ceremony credential not stored")
	}
}
