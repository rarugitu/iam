package keys

import (
	"bytes"
	"crypto"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/store"
)

var (
	masterA = bytes.Repeat([]byte{0xa}, 32)
	masterB = bytes.Repeat([]byte{0xb}, 32)
	t0      = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	day     = 24 * time.Hour
)

// env is one database with a Keys and an audit Log under one master key.
type env struct {
	t    *testing.T
	path string
	s    *store.Store
	k    *Keys
	log  *audit.Log
}

func newEnv(t *testing.T) *env {
	t.Helper()
	return openEnv(t, filepath.Join(t.TempDir(), "iam.db"), masterA)
}

// openEnv opens path as another process would, with its own master key.
func openEnv(t *testing.T, path string, master []byte) *env {
	t.Helper()
	s, err := store.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	k, err := New(master)
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.New(master, slog.New(slog.NewJSONHandler(io.Discard, nil)), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return &env{t: t, path: path, s: s, k: k, log: log}
}

func (e *env) write(fn func(tx *audit.Tx) error) error {
	return e.log.Write(e.t.Context(), e.s, fn)
}

func (e *env) maintain(now time.Time) error {
	return e.write(func(tx *audit.Tx) error { return e.k.Maintain(e.t.Context(), tx, now) })
}

func (e *env) mustMaintain(now time.Time) {
	e.t.Helper()
	if err := e.maintain(now); err != nil {
		e.t.Fatalf("Maintain at %s: %v", now, err)
	}
}

func (e *env) rotate(now time.Time) (Info, error) {
	var info Info
	err := e.write(func(tx *audit.Tx) (err error) {
		info, err = e.k.Rotate(e.t.Context(), tx, audit.Actor{ID: audit.ActorCLI}, now)
		return err
	})
	return info, err
}

func (e *env) emergency(now time.Time) (Info, int64) {
	e.t.Helper()
	var info Info
	var removed int64
	err := e.write(func(tx *audit.Tx) (err error) {
		info, removed, err = e.k.RotateEmergency(e.t.Context(), tx, audit.Actor{ID: audit.ActorCLI}, now)
		return err
	})
	if err != nil {
		e.t.Fatalf("RotateEmergency: %v", err)
	}
	return info, removed
}

func (e *env) list(now time.Time) []Info {
	e.t.Helper()
	var out []Info
	if err := e.s.Read(e.t.Context(), func(tx *sql.Tx) (err error) {
		out, err = List(e.t.Context(), tx, now)
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
	return out
}

// states renders List as "kid:state" in signs_from order.
func (e *env) states(now time.Time) []string {
	e.t.Helper()
	var out []string
	for _, i := range e.list(now) {
		out = append(out, i.Kid+":"+string(i.State))
	}
	return out
}

func (e *env) active(now time.Time) (Signing, error) {
	var sg Signing
	err := e.s.Read(e.t.Context(), func(tx *sql.Tx) (err error) {
		sg, err = e.k.Active(e.t.Context(), tx, now)
		return err
	})
	return sg, err
}

func (e *env) activeKid(now time.Time) string {
	e.t.Helper()
	sg, err := e.active(now)
	if err != nil {
		e.t.Fatalf("Active at %s: %v", now, err)
	}
	return sg.Kid
}

func (e *env) check() error {
	return e.s.Read(e.t.Context(), func(tx *sql.Tx) error { return e.k.Check(e.t.Context(), tx) })
}

// audit returns "actor action target details" for every entry after seq
// from, and verifies the chain.
func (e *env) audit(from int) []string {
	e.t.Helper()
	var out []string
	var n int64
	err := e.s.Read(e.t.Context(), func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(e.t.Context(),
			`SELECT seq, actor, action, target, details FROM audit_log ORDER BY seq`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var actor, action, target, details string
			if err := rows.Scan(&n, &actor, &action, &target, &details); err != nil {
				return err
			}
			if int(n) > from {
				out = append(out, strings.TrimSpace(actor+" "+action+" "+target+" "+details))
			}
		}
		return rows.Err()
	})
	if err != nil {
		e.t.Fatal(err)
	}
	if n > 0 {
		if err := e.log.Verify(e.t.Context(), e.s, 1, n); err != nil {
			e.t.Fatalf("audit chain: %v", err)
		}
	}
	return out
}

func (e *env) auditCount() int { return len(e.audit(0)) }

func (e *env) exec(q string, args ...any) {
	e.t.Helper()
	if err := e.s.Write(e.t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(e.t.Context(), q, args...)
		return err
	}); err != nil {
		e.t.Fatalf("%s: %v", q, err)
	}
}

// reseal decrypts kid's private key and seals it again with the additional
// data of aadKid, as only a holder of the master key could.
func (e *env) reseal(kid, aadKid string) []byte {
	e.t.Helper()
	sealed := e.sealed(kid)
	ns := e.k.aead.NonceSize()
	der, err := e.k.aead.Open(nil, sealed[:ns], sealed[ns:], []byte(aadPrefix+kid))
	if err != nil {
		e.t.Fatal(err)
	}
	nonce := make([]byte, ns)
	rand.Read(nonce)
	return e.k.aead.Seal(nonce, nonce, der, []byte(aadPrefix+aadKid))
}

// sealed returns a copy of the stored private_key blob of kid.
func (e *env) sealed(kid string) []byte {
	e.t.Helper()
	var b []byte
	if err := e.s.Read(e.t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(e.t.Context(), `SELECT private_key FROM signing_keys WHERE kid = ?`, kid).Scan(&b)
	}); err != nil {
		e.t.Fatal(err)
	}
	return b
}

// dump is every signing_keys row, to prove a refused call changed nothing.
func (e *env) dump() string {
	e.t.Helper()
	var b strings.Builder
	err := e.s.Read(e.t.Context(), func(tx *sql.Tx) error {
		rs, err := rows(e.t.Context(), tx)
		for _, r := range rs {
			b.WriteString(r.kid + base64.StdEncoding.EncodeToString(r.public) +
				base64.StdEncoding.EncodeToString(r.sealed) + time.Unix(r.createdAt, 0).String() + time.Unix(r.signsFrom, 0).String() + "\n")
		}
		return err
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return b.String()
}

func TestNewMasterKeySize(t *testing.T) {
	for _, n := range []int{0, 16, 31, 33, 64} {
		if _, err := New(make([]byte, n)); err == nil {
			t.Errorf("New with a %d-byte master key: no error", n)
		}
	}
}

func TestEmptyStore(t *testing.T) {
	e := newEnv(t)
	if _, err := e.active(t0); !errors.Is(err, ErrNoActiveKey) {
		t.Fatalf("Active on an empty store = %v, want ErrNoActiveKey", err)
	}
	if got := e.list(t0); len(got) != 0 {
		t.Fatalf("List = %v, want none", got)
	}
	if err := e.check(); err != nil {
		t.Fatalf("Check on an empty store: %v", err)
	}
}

func TestFirstRun(t *testing.T) {
	e := newEnv(t)
	e.mustMaintain(t0)
	l := e.list(t0)
	if len(l) != 1 || l[0].State != StateActive || !l[0].SignsFrom.Equal(t0) || !l[0].CreatedAt.Equal(t0) {
		t.Fatalf("after first run: %+v, want one key active from t0", l)
	}
	sg, err := e.active(t0)
	if err != nil {
		t.Fatal(err)
	}
	if sg.Kid != l[0].Kid || sg.Key.N.BitLen() != 2048 || !sg.Key.PublicKey.Equal(l[0].Public) {
		t.Fatalf("active key %s (%d bits) does not match the listed key %s", sg.Kid, sg.Key.N.BitLen(), l[0].Kid)
	}
	// The key signs RS256 and the published public key verifies it.
	sum := sha256.Sum256([]byte("payload"))
	sig, err := rsa.SignPKCS1v15(nil, sg.Key, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	if err := rsa.VerifyPKCS1v15(l[0].Public, crypto.SHA256, sum[:], sig); err != nil {
		t.Fatalf("published key does not verify: %v", err)
	}
	want := []string{"system key.created " + sg.Kid + " signs_from=2026-01-01T12:00:00Z reason=first_run"}
	if got := e.audit(0); !slices.Equal(got, want) {
		t.Fatalf("audit = %q, want %q", got, want)
	}
	// Nothing more to do on later runs: no new key, no audit entry.
	e.mustMaintain(t0.Add(time.Minute))
	e.mustMaintain(t0.Add(88 * day))
	if n := len(e.list(t0)); n != 1 || e.auditCount() != 1 {
		t.Fatalf("after idle runs: %d keys, %d audit entries; want 1, 1", n, e.auditCount())
	}
}

// TestLifecycle walks one key through next → active → retired → deleted
// with an injected clock (PRD §5.5).
func TestLifecycle(t *testing.T) {
	e := newEnv(t)
	e.mustMaintain(t0)
	a := e.activeKid(t0)

	// Rotation starts RotationPeriod−PublishLead after A started signing,
	// not a second earlier.
	e.mustMaintain(t0.Add(89*day - time.Second))
	if got := e.states(t0.Add(89*day - time.Second)); len(got) != 1 {
		t.Fatalf("rotation started early: %v", got)
	}
	e.mustMaintain(t0.Add(89 * day))
	l := e.list(t0.Add(89 * day))
	if len(l) != 2 {
		t.Fatalf("no next key at day 89: %+v", l)
	}
	b := l[1].Kid
	if b == a || l[1].State != StateNext || !l[1].SignsFrom.Equal(t0.Add(90*day)) || !l[1].CreatedAt.Equal(t0.Add(89*day)) {
		t.Fatalf("next key = %+v, want a new key published at day 89 signing from day 90", l[1])
	}
	if got, want := e.audit(1), []string{"system key.created " + b + " signs_from=2026-04-01T12:00:00Z reason=scheduled"}; !slices.Equal(got, want) {
		t.Fatalf("audit = %q, want %q", got, want)
	}
	// Running again while B is pending adds nothing.
	e.mustMaintain(t0.Add(89*day + time.Hour))
	if n := len(e.list(t0)); n != 2 || e.auditCount() != 2 {
		t.Fatalf("second scheduled rotation: %d keys, %d entries", n, e.auditCount())
	}

	// B is published ≥ 24 h before it signs; the switch needs no writer.
	steps := []struct {
		at     time.Duration
		active string
		states []string
	}{
		{89 * day, a, []string{a + ":active", b + ":next"}},
		{90*day - time.Second, a, []string{a + ":active", b + ":next"}},
		{90 * day, b, []string{a + ":retired", b + ":active"}},
		{91*day - time.Second, b, []string{a + ":retired", b + ":active"}},
	}
	for _, st := range steps {
		now := t0.Add(st.at)
		if got := e.activeKid(now); got != st.active {
			t.Errorf("at %v: active = %s, want %s", st.at, got, st.active)
		}
		if got := e.states(now); !slices.Equal(got, st.states) {
			t.Errorf("at %v: states = %v, want %v", st.at, got, st.states)
		}
		// Maintenance never deletes A before RetireGrace has passed.
		e.mustMaintain(now)
		if got := e.states(now); !slices.Equal(got, st.states) {
			t.Errorf("at %v after Maintain: states = %v, want %v", st.at, got, st.states)
		}
	}

	// A stays published RetireGrace after it stopped signing, then goes.
	e.mustMaintain(t0.Add(91 * day))
	if got, want := e.states(t0.Add(91*day)), []string{b + ":active"}; !slices.Equal(got, want) {
		t.Fatalf("at day 91: states = %v, want %v", got, want)
	}
	if got, want := e.audit(2), []string{"system key.deleted " + a}; !slices.Equal(got, want) {
		t.Fatalf("audit = %q, want %q", got, want)
	}

	// B's own rotation follows 90 days after B started signing.
	e.mustMaintain(t0.Add(179*day - time.Second))
	if n := len(e.list(t0)); n != 1 {
		t.Fatalf("B rotated early: %d keys", n)
	}
	e.mustMaintain(t0.Add(179 * day))
	l = e.list(t0.Add(179 * day))
	if len(l) != 2 || l[1].State != StateNext || !l[1].SignsFrom.Equal(t0.Add(180*day)) {
		t.Fatalf("B's rotation: %+v", l)
	}
}

// TestMaintainAfterDowntime: a server that was down when rotation was due
// still publishes the new key PublishLead before it signs, and deletes
// retired keys whose grace ended while it was down.
func TestMaintainAfterDowntime(t *testing.T) {
	e := newEnv(t)
	e.mustMaintain(t0)
	a := e.activeKid(t0)
	now := t0.Add(120 * day)
	e.mustMaintain(now)
	l := e.list(now)
	if len(l) != 2 || l[0].State != StateActive || l[1].State != StateNext || !l[1].SignsFrom.Equal(now.Add(PublishLead)) {
		t.Fatalf("late rotation: %+v, want next signing %s", l, now.Add(PublishLead))
	}
	b := l[1].Kid
	// Down again across B's activation and A's grace: one run catches up.
	now = t0.Add(220 * day) // B signs from day 121, so its rotation was due at day 210
	if got := e.activeKid(now); got != b {
		t.Fatalf("active = %s, want %s", got, b)
	}
	e.mustMaintain(now)
	l = e.list(now)
	if len(l) != 2 || l[0].Kid != b || l[0].State != StateActive || l[1].State != StateNext || !l[1].SignsFrom.Equal(now.Add(PublishLead)) {
		t.Fatalf("after second downtime: %+v", l)
	}
	if got := e.audit(2); len(got) != 2 || got[0] != "system key.deleted "+a || !strings.HasPrefix(got[1], "system key.created "+l[1].Kid) {
		t.Fatalf("audit = %q", got)
	}
}

// TestMaintainDeletesOnlyExpiredRetired: with several retired keys, each
// goes RetireGrace after its own successor started signing.
func TestMaintainDeletesOnlyExpiredRetired(t *testing.T) {
	e := newEnv(t)
	e.mustMaintain(t0)
	a := e.activeKid(t0)
	if _, err := e.rotate(t0.Add(time.Hour)); err != nil { // B signs from t0+25h
		t.Fatal(err)
	}
	b := e.activeKid(t0.Add(25 * time.Hour))
	if _, err := e.rotate(t0.Add(30 * time.Hour)); err != nil { // C signs from t0+54h
		t.Fatal(err)
	}
	c := e.activeKid(t0.Add(54 * time.Hour))
	if got, want := e.states(t0.Add(49*time.Hour-time.Second)), []string{a + ":retired", b + ":active", c + ":next"}; !slices.Equal(got, want) {
		t.Fatalf("setup: %v, want %v", got, want)
	}
	// At t0+49h: A's grace (from 25h) is over; B is still active.
	e.mustMaintain(t0.Add(49 * time.Hour))
	if got, want := e.states(t0.Add(49*time.Hour)), []string{b + ":active", c + ":next"}; !slices.Equal(got, want) {
		t.Fatalf("at 49h: %v, want %v", got, want)
	}
	// At t0+77h59m59s, B (retired at 54h) is still published.
	e.mustMaintain(t0.Add(78*time.Hour - time.Second))
	if got, want := e.states(t0.Add(78*time.Hour-time.Second)), []string{b + ":retired", c + ":active"}; !slices.Equal(got, want) {
		t.Fatalf("at 78h-1s: %v, want %v", got, want)
	}
	e.mustMaintain(t0.Add(78 * time.Hour))
	if got, want := e.states(t0.Add(78*time.Hour)), []string{c + ":active"}; !slices.Equal(got, want) {
		t.Fatalf("at 78h: %v, want %v", got, want)
	}
}

func TestRotate(t *testing.T) {
	e := newEnv(t)
	// On an empty store the first key signs at once (no key to hand over from).
	first, err := e.rotate(t0)
	if err != nil {
		t.Fatal(err)
	}
	if first.State != StateActive || !first.SignsFrom.Equal(t0) || e.activeKid(t0) != first.Kid {
		t.Fatalf("first rotate: %+v", first)
	}
	now := t0.Add(10 * day)
	next, err := e.rotate(now)
	if err != nil {
		t.Fatal(err)
	}
	if next.State != StateNext || !next.SignsFrom.Equal(now.Add(PublishLead)) || next.Kid == first.Kid {
		t.Fatalf("rotate: %+v, want next signing from %s", next, now.Add(PublishLead))
	}
	if got := e.activeKid(now.Add(PublishLead - time.Second)); got != first.Kid {
		t.Fatalf("new key signs before PublishLead: active = %s", got)
	}
	if got := e.activeKid(now.Add(PublishLead)); got != next.Kid {
		t.Fatalf("new key not active after PublishLead: active = %s", got)
	}
	want := []string{
		"cli key.created " + first.Kid + " signs_from=2026-01-01T12:00:00Z reason=first",
		"cli key.created " + next.Kid + " signs_from=2026-01-12T12:00:00Z reason=manual",
	}
	if got := e.audit(0); !slices.Equal(got, want) {
		t.Fatalf("audit = %q, want %q", got, want)
	}

	// A second rotation while one is pending is refused and writes nothing.
	before, entries := e.dump(), e.auditCount()
	if _, err := e.rotate(now.Add(PublishLead - time.Second)); !errors.Is(err, ErrRotationPending) || !strings.Contains(err.Error(), next.Kid) {
		t.Fatalf("rotate while pending = %v, want ErrRotationPending naming %s", err, next.Kid)
	}
	if e.dump() != before || e.auditCount() != entries {
		t.Fatal("refused rotation changed the database")
	}
	// Scheduled maintenance doesn't add a third key either.
	e.mustMaintain(now.Add(time.Hour))
	if e.dump() != before {
		t.Fatal("Maintain added a key while one is pending")
	}
	// Once the next key signs, a new rotation is allowed.
	if _, err := e.rotate(now.Add(PublishLead)); err != nil {
		t.Fatalf("rotate after activation: %v", err)
	}
}

func TestRotateEmergency(t *testing.T) {
	e := newEnv(t)
	e.mustMaintain(t0)
	if _, err := e.rotate(t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.rotate(t0.Add(30 * time.Hour)); err != nil {
		t.Fatal(err)
	}
	now := t0.Add(40 * time.Hour) // one retired, one active, one next
	if got := e.states(now); len(got) != 3 {
		t.Fatalf("setup: %v", got)
	}
	entries := e.auditCount()
	dropped := e.list(now)
	info, removed := e.emergency(now)
	if removed != 3 {
		t.Fatalf("removed = %d, want 3", removed)
	}
	// The new key signs at once and is the only one published.
	if info.State != StateActive || e.activeKid(now) != info.Kid {
		t.Fatalf("emergency key %+v is not active", info)
	}
	if got, want := e.states(now), []string{info.Kid + ":active"}; !slices.Equal(got, want) {
		t.Fatalf("after emergency: %v, want %v", got, want)
	}
	var want []string
	for _, d := range dropped {
		want = append(want, "cli key.deleted "+d.Kid+" reason=emergency")
	}
	want = append(want, "cli key.created "+info.Kid+" signs_from=2026-01-03T04:00:00Z reason=emergency removed=3")
	if got := e.audit(entries); !slices.Equal(got, want) {
		t.Fatalf("audit = %q, want %q", got, want)
	}
	// Twice in the same second still leaves exactly one key.
	info2, removed := e.emergency(now)
	if removed != 1 || slices.Compare(e.states(now), []string{info2.Kid + ":active"}) != 0 {
		t.Fatalf("second emergency: removed %d, states %v", removed, e.states(now))
	}
}

// TestWrongMasterKey: a master key that can't open the stored keys stops
// everything but --emergency (PRD §5.5).
func TestWrongMasterKey(t *testing.T) {
	a := newEnv(t)
	a.mustMaintain(t0)
	if _, err := a.rotate(t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	b := openEnv(t, a.path, masterB)
	before, entries := a.dump(), a.auditCount()

	if err := b.check(); !errors.Is(err, ErrUndecryptable) || !strings.Contains(err.Error(), "iam keys rotate --emergency") ||
		!strings.Contains(err.Error(), "if it wasn't, the database was changed outside iam: restore a backup instead") {
		t.Fatalf("Check with another master key = %v, want ErrUndecryptable naming --emergency and, for an unchanged key, a restore", err)
	}
	if _, err := b.active(t0); !errors.Is(err, ErrUndecryptable) {
		t.Fatalf("Active with another master key = %v, want ErrUndecryptable", err)
	}
	if _, err := b.rotate(t0.Add(40 * time.Hour)); !errors.Is(err, ErrUndecryptable) {
		t.Fatalf("Rotate with another master key = %v, want ErrUndecryptable", err)
	}
	// Even with a rotation due, maintenance doesn't add a key sealed under
	// a second master key.
	if err := b.maintain(t0.Add(200 * day)); !errors.Is(err, ErrUndecryptable) {
		t.Fatalf("Maintain with another master key = %v, want ErrUndecryptable", err)
	}
	if a.dump() != before {
		t.Fatal("refused calls changed signing_keys")
	}
	// No refused call appended an audit entry.
	if n := a.auditCount(); n != entries {
		t.Fatalf("audit entries %d, want %d", n, entries)
	}

	// --emergency works without opening the old keys. Its audit entries
	// are chained under master B, so the chain no longer verifies across
	// them with either key: losing the master key makes earlier entries
	// unverifiable, as PRD §8 accepts.
	info, removed := b.emergency(t0.Add(2 * time.Hour))
	if removed != 2 {
		t.Fatalf("removed = %d, want 2", removed)
	}
	if err := b.check(); err != nil {
		t.Fatalf("Check after emergency: %v", err)
	}
	if got := b.activeKid(t0.Add(2 * time.Hour)); got != info.Kid {
		t.Fatalf("active = %s, want %s", got, info.Kid)
	}
	// Now master A is the one that can't open them.
	if err := a.check(); !errors.Is(err, ErrUndecryptable) {
		t.Fatalf("Check with the old master key = %v, want ErrUndecryptable", err)
	}
}

// The audit witness's master-key fingerprint (PRD §5.8) is derived under
// another HKDF label than the sealing key: HKDF-Expand under one label
// gives prefixes of the same stream, so a fingerprint that is no part of
// the sealing key comes from a different label and reveals nothing of it.
func TestFingerprintIsNotKEK(t *testing.T) {
	for _, mk := range [][]byte{masterA, masterB} {
		kek, err := hkdf.Key(sha256.New, mk, nil, hkdfInfo, 32)
		if err != nil {
			t.Fatal(err)
		}
		l, err := audit.New(mk, slog.New(slog.NewJSONHandler(io.Discard, nil)), time.Now)
		if err != nil {
			t.Fatal(err)
		}
		if fp := l.Fingerprint(); fp == "" || strings.Contains(hex.EncodeToString(kek), fp) {
			t.Fatalf("fingerprint %q is part of the sealing key", fp)
		}
	}
}

// TestCLIRotationSeenWithoutRestart: another process's rotation is visible
// on the next read; nothing is cached (PRD §7).
func TestCLIRotationSeenWithoutRestart(t *testing.T) {
	server := newEnv(t)
	server.mustMaintain(t0)
	old := server.activeKid(t0)
	cli := openEnv(t, server.path, masterA)
	if _, err := cli.rotate(t0.Add(time.Hour)); err != nil {
		t.Fatal(err)
	}
	if n := len(server.list(t0.Add(time.Hour))); n != 2 {
		t.Fatalf("server sees %d keys after the CLI rotation, want 2", n)
	}
	info, _ := cli.emergency(t0.Add(2 * time.Hour))
	if got := server.activeKid(t0.Add(2 * time.Hour)); got != info.Kid || got == old {
		t.Fatalf("server signs with %s after the CLI emergency rotation, want %s", got, info.Kid)
	}
}

func TestAtRestEncryption(t *testing.T) {
	e := newEnv(t)
	e.mustMaintain(t0)
	sg := e.activeKid(t0)
	s, err := e.active(t0)
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.MarshalPKCS8PrivateKey(s.Key)
	if err != nil {
		t.Fatal(err)
	}
	sealed := e.sealed(sg)
	if bytes.Contains(sealed, der) || bytes.Contains(sealed, s.Key.D.Bytes()) || bytes.Contains(sealed, s.Key.Primes[0].Bytes()) {
		t.Fatal("private key stored in clear")
	}
	if len(sealed) != 12+len(der)+16 {
		t.Fatalf("sealed length %d, want nonce + PKCS#8 (%d) + tag", len(sealed), len(der))
	}
}

// TestTamperedRows: a sealed key moved to another row, a swapped public
// key or a damaged blob is refused, not used.
func TestTamperedRows(t *testing.T) {
	tests := []struct {
		name   string
		tamper func(e *env, a, b string)
	}{
		{"private key moved to another kid", func(e *env, a, b string) {
			e.exec(`UPDATE signing_keys SET private_key = (SELECT private_key FROM signing_keys WHERE kid = ?) WHERE kid = ?`, b, a)
		}},
		{"public key of another key", func(e *env, a, b string) {
			e.exec(`UPDATE signing_keys SET public_key = (SELECT public_key FROM signing_keys WHERE kid = ?) WHERE kid = ?`, b, a)
		}},
		{"flipped ciphertext byte", func(e *env, a, _ string) {
			sealed := e.sealed(a)
			sealed[20] ^= 1
			e.exec(`UPDATE signing_keys SET private_key = ? WHERE kid = ?`, sealed, a)
		}},
		{"flipped tag byte", func(e *env, a, _ string) {
			sealed := e.sealed(a)
			sealed[len(sealed)-1] ^= 0x80
			e.exec(`UPDATE signing_keys SET private_key = ? WHERE kid = ?`, sealed, a)
		}},
		{"whole row copied under another kid", func(e *env, a, b string) {
			e.exec(`UPDATE signing_keys SET (public_key, private_key) = (SELECT public_key, private_key FROM signing_keys WHERE kid = ?) WHERE kid = ?`, b, a)
		}},
		// Only the GCM additional data catches this one: the key, public
		// key and kid all match, but it was sealed for another row.
		{"sealed for another kid", func(e *env, a, b string) {
			e.exec(`UPDATE signing_keys SET private_key = ? WHERE kid = ?`, e.reseal(a, b), a)
		}},
		{"truncated", func(e *env, a, _ string) {
			e.exec(`UPDATE signing_keys SET private_key = substr(private_key, 1, 27) WHERE kid = ?`, a)
		}},
		{"empty", func(e *env, a, _ string) {
			e.exec(`UPDATE signing_keys SET private_key = x'' WHERE kid = ?`, a)
		}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			e.mustMaintain(t0)
			a := e.activeKid(t0)
			if _, err := e.rotate(t0); err != nil {
				t.Fatal(err)
			}
			b := e.list(t0)[1].Kid
			// Keep the original sealed bytes to detect a no-op tamper.
			before := e.dump()
			tc.tamper(e, a, b)
			if e.dump() == before {
				t.Fatal("tamper changed nothing")
			}
			if err := e.check(); !errors.Is(err, ErrUndecryptable) || !strings.Contains(err.Error(), a) {
				t.Fatalf("Check = %v, want ErrUndecryptable for %s", err, a)
			}
			if _, err := e.active(t0); !errors.Is(err, ErrUndecryptable) {
				t.Fatalf("Active = %v, want ErrUndecryptable", err)
			}
		})
	}
}

// TestKidNotThumbprint: a row whose kid isn't its key's thumbprint is
// refused even when sealed consistently for that kid, so JWKS never
// publishes a key under a kid it doesn't have.
func TestKidNotThumbprint(t *testing.T) {
	e := newEnv(t)
	e.mustMaintain(t0)
	a := e.activeKid(t0)
	fake := strings.Repeat("A", 43)
	e.exec(`INSERT INTO signing_keys (kid, public_key, private_key, created_at, signs_from)
		SELECT ?, public_key, ?, created_at, signs_from + 1 FROM signing_keys WHERE kid = ?`, fake, e.reseal(a, fake), a)
	if err := e.check(); !errors.Is(err, ErrUndecryptable) || !strings.Contains(err.Error(), fake) {
		t.Fatalf("Check = %v, want ErrUndecryptable for %s", err, fake)
	}
	if _, err := e.active(t0.Add(time.Second)); !errors.Is(err, ErrUndecryptable) {
		t.Fatalf("Active = %v, want ErrUndecryptable", err)
	}
}

// TestClockWentBack: with only keys that sign in the future there is no
// active key and maintenance adds none.
func TestClockWentBack(t *testing.T) {
	e := newEnv(t)
	e.mustMaintain(t0)
	before := t0.Add(-time.Hour)
	if _, err := e.active(before); !errors.Is(err, ErrNoActiveKey) {
		t.Fatalf("Active before the first key = %v, want ErrNoActiveKey", err)
	}
	e.mustMaintain(before)
	if got := e.states(before); len(got) != 1 || !strings.HasSuffix(got[0], ":next") {
		t.Fatalf("states = %v, want the one key as next", got)
	}
}

// TestThumbprint checks the kid against RFC 7638 §3.1's example.
func TestThumbprint(t *testing.T) {
	n, err := base64.RawURLEncoding.DecodeString("0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw")
	if err != nil {
		t.Fatal(err)
	}
	pub := &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: 65537}
	if got, want := Thumbprint(pub), "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs"; got != want {
		t.Fatalf("Thumbprint = %s, want %s", got, want)
	}
	// Distinct keys get distinct kids.
	k1, _ := rsa.GenerateKey(rand.Reader, 2048)
	k2, _ := rsa.GenerateKey(rand.Reader, 2048)
	if Thumbprint(&k1.PublicKey) == Thumbprint(&k2.PublicKey) {
		t.Fatal("two keys share a kid")
	}
}
