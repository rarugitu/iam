package session

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/store"
)

var (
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
		slog.New(slog.NewJSONHandler(&bytes.Buffer{}, nil)), func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	return &env{t: t, store: s, log: l}
}

func (e *env) exec(query string, args ...any) {
	e.t.Helper()
	err := e.store.Write(e.t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(e.t.Context(), query, args...)
		return err
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

func (e *env) count(query string, args ...any) int {
	e.t.Helper()
	var n int
	err := e.store.Read(e.t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(e.t.Context(), query, args...).Scan(&n)
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return n
}

func (e *env) user(name, status string) string {
	e.t.Helper()
	sub := uuid.NewV7().String()
	e.exec(`INSERT INTO users (sub, username, status) VALUES (?, ?, ?)`, sub, name, status)
	return sub
}

func (e *env) create(sub string, now time.Time) string {
	e.t.Helper()
	var id string
	err := e.store.Write(e.t.Context(), func(tx *sql.Tx) error {
		var err error
		id, err = Create(e.t.Context(), tx, now, sub)
		return err
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return id
}

func (e *env) get(id string, now time.Time) (Session, error) {
	r := httptest.NewRequest("GET", "https://iam.test/", nil)
	if id != "" {
		r.AddCookie(&http.Cookie{Name: CookieName, Value: id})
	}
	return Get(e.t.Context(), e.store, now, r)
}

func (e *env) write(fn func(ctx context.Context, tx *audit.Tx) error) error {
	ctx := e.t.Context()
	return e.log.Write(ctx, e.store, func(tx *audit.Tx) error { return fn(ctx, tx) })
}

func (e *env) actions() []string {
	e.t.Helper()
	var out []string
	err := e.store.Read(e.t.Context(), func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(e.t.Context(),
			`SELECT action || ' ' || target || ' ' || details FROM audit_log ORDER BY seq`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var s string
			if err := rows.Scan(&s); err != nil {
				return err
			}
			out = append(out, s)
		}
		return rows.Err()
	})
	if err != nil {
		e.t.Fatal(err)
	}
	if len(out) > 0 {
		if err := e.log.Verify(e.t.Context(), e.store, 1, int64(len(out))); err != nil {
			e.t.Fatalf("audit chain: %v", err)
		}
	}
	return out
}

func TestCreate(t *testing.T) {
	e := newEnv(t)
	sub := e.user("alice", "active")
	id := e.create(sub, t0)

	raw, err := base64.RawURLEncoding.Strict().DecodeString(id)
	if err != nil || len(raw) != 32 {
		t.Fatalf("id %q: want 32 bytes base64url, got %d bytes, %v", id, len(raw), err)
	}
	hash := sha256.Sum256(raw)
	// Only the hash is stored (PRD §5.3), with all three times set.
	if n := e.count(`SELECT count(*) FROM sessions WHERE id_hash = ? AND user_sub = ?
		AND auth_time = ?3 AND last_active = ?3 AND created_at = ?3`, hash[:], sub, t0.Unix()); n != 1 {
		t.Fatalf("session row by hash: %d, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM sessions WHERE id_hash = ?`, raw); n != 0 {
		t.Fatal("raw ID stored")
	}

	// Every login gets a new ID (PRD §5.3).
	if id2 := e.create(sub, t0); id2 == id {
		t.Fatal("second login reused the session ID")
	}
	if n := e.count(`SELECT count(*) FROM sessions`); n != 2 {
		t.Fatalf("sessions: %d, want 2", n)
	}
	// Create audits nothing itself: the login or enrollment it belongs to does.
	if a := e.actions(); len(a) != 0 {
		t.Fatalf("audit: %v", a)
	}
}

func TestCreateRollsBackWithCaller(t *testing.T) {
	e := newEnv(t)
	sub := e.user("alice", "active")
	boom := errors.New("boom")
	err := e.store.Write(t.Context(), func(tx *sql.Tx) error {
		if _, err := Create(t.Context(), tx, t0, sub); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if n := e.count(`SELECT count(*) FROM sessions`); n != 0 {
		t.Fatalf("sessions after rollback: %d", n)
	}
}

func TestCreateSweepsExpired(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.user("alice", "active"), e.user("bob", "active")
	old := e.create(bob, t0)                     // kept alive, but absolute-expired
	live := e.create(alice, t0.Add(7*time.Hour)) // live at the sweep
	for h := time.Hour; h < AbsoluteTimeout; h += time.Hour {
		if _, err := e.get(old, t0.Add(h)); err != nil {
			t.Fatalf("keep-alive at %v: %v", h, err)
		}
	}
	now := t0.Add(AbsoluteTimeout)
	e.exec(`UPDATE sessions SET last_active = ? WHERE id_hash = ?`, now.Add(-time.Hour).Unix(), mustHash(t, live))
	idle := e.create(alice, now.Add(-IdleTimeout)) // idle-expired, well within 7 d
	e.create(alice, now)
	for _, id := range []string{idle, old} {
		if n := e.count(`SELECT count(*) FROM sessions WHERE id_hash = ?`, mustHash(t, id)); n != 0 {
			t.Error("expired session not swept")
		}
	}
	if n := e.count(`SELECT count(*) FROM sessions WHERE id_hash = ?`, mustHash(t, live)); n != 1 {
		t.Error("live session swept")
	}
}

func mustHash(t *testing.T, id string) []byte {
	t.Helper()
	h, ok := idHash(id)
	if !ok {
		t.Fatalf("bad id %q", id)
	}
	return h
}

func TestGetRejects(t *testing.T) {
	e := newEnv(t)
	sub := e.user("alice", "active")
	id := e.create(sub, t0)
	unknown := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32))
	tests := []struct{ name, value string }{
		{"no cookie", ""},
		{"empty", "="},
		{"not base64url", strings.Repeat("+", 43)},
		{"padded", id + "="},
		{"short", id[:42]},
		{"long", id + "AA"},
		{"16 bytes", base64.RawURLEncoding.EncodeToString(make([]byte, 16))},
		{"unknown", unknown},
		{"raw hash as ID", base64.RawURLEncoding.EncodeToString(mustHash(t, id))},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := e.get(tt.value, t0.Add(time.Minute)); !errors.Is(err, ErrNoSession) {
				t.Fatalf("got %v, want ErrNoSession", err)
			}
		})
	}
	// Wrong cookie name: the ID only counts under the __Host- name.
	r := httptest.NewRequest("GET", "https://iam.test/", nil)
	r.AddCookie(&http.Cookie{Name: "iam_session", Value: id})
	if _, err := Get(t.Context(), e.store, t0, r); !errors.Is(err, ErrNoSession) {
		t.Fatalf("wrong cookie name: %v", err)
	}
	// None of that touched the real session.
	if _, err := e.get(id, t0.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
}

func TestGetActivity(t *testing.T) {
	e := newEnv(t)
	sub := e.user("alice", "active")
	id := e.create(sub, t0)
	now := t0.Add(3 * time.Hour)
	s, err := e.get(id, now)
	if err != nil {
		t.Fatal(err)
	}
	want := Session{UserSub: sub, AuthTime: t0, LastActive: now, CreatedAt: t0}
	if !s.AuthTime.Equal(want.AuthTime) || !s.LastActive.Equal(want.LastActive) ||
		!s.CreatedAt.Equal(want.CreatedAt) || s.UserSub != want.UserSub {
		t.Fatalf("got %+v, want %+v", s, want)
	}
	if n := e.count(`SELECT count(*) FROM sessions WHERE last_active = ?`, now.Unix()); n != 1 {
		t.Fatal("last_active not recorded")
	}
}

// PRD §5.3: idle 8 h, absolute 7 d, any presenting request is activity.
func TestExpiry(t *testing.T) {
	tests := []struct {
		name    string
		touches []time.Duration // successful requests after creation
		at      time.Duration   // the request under test
		live    bool
	}{
		{"fresh", nil, 0, true},
		{"idle just under 8 h", nil, IdleTimeout - time.Second, true},
		{"idle exactly 8 h", nil, IdleTimeout, false},
		{"idle over 8 h", nil, IdleTimeout + time.Hour, false},
		{"activity extends idle", []time.Duration{7 * time.Hour}, 15*time.Hour - time.Second, true},
		{"idle after last activity", []time.Duration{7 * time.Hour}, 15 * time.Hour, false},
		{"absolute just under 7 d", keepAlive(AbsoluteTimeout - time.Hour), AbsoluteTimeout - time.Second, true},
		{"absolute exactly 7 d", keepAlive(AbsoluteTimeout - time.Hour), AbsoluteTimeout, false},
		{"absolute over 7 d", keepAlive(AbsoluteTimeout - time.Hour), AbsoluteTimeout + time.Hour, false},
		{"clock before creation", nil, -time.Hour, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t)
			id := e.create(e.user("alice", "active"), t0)
			for _, d := range tt.touches {
				if _, err := e.get(id, t0.Add(d)); err != nil {
					t.Fatalf("touch at %v: %v", d, err)
				}
			}
			_, err := e.get(id, t0.Add(tt.at))
			if tt.live && err != nil {
				t.Fatalf("got %v, want live", err)
			}
			if !tt.live {
				if !errors.Is(err, ErrNoSession) {
					t.Fatalf("got %v, want ErrNoSession", err)
				}
				// The expired row is gone, so going back in time can't revive it.
				if n := e.count(`SELECT count(*) FROM sessions`); n != 0 {
					t.Fatalf("expired row kept: %d", n)
				}
				if _, err := e.get(id, t0); !errors.Is(err, ErrNoSession) {
					t.Fatal("expired session revived")
				}
			}
		})
	}
}

// keepAlive returns hourly touches up to and including until.
func keepAlive(until time.Duration) []time.Duration {
	var out []time.Duration
	for d := time.Hour; d <= until; d += time.Hour {
		out = append(out, d)
	}
	return out
}

func TestGetInactiveUser(t *testing.T) {
	for _, status := range []string{"disabled", "invited"} {
		t.Run(status, func(t *testing.T) {
			e := newEnv(t)
			// Active users with live sessions on both sides of alice, by
			// creation, sub and username: what counts is the status of the
			// session's own user, not whether some user is active or what
			// the first or last user's status is.
			aarons := e.create(e.user("aaron", "active"), t0)
			sub := e.user("alice", "active")
			id := e.create(sub, t0)
			zoes := e.create(e.user("zoe", "active"), t0)
			// Disabling deletes sessions (rbac.DisableUser); a row left behind
			// still must not work.
			e.exec(`UPDATE users SET status = ? WHERE sub = ?`, status, sub)
			if _, err := e.get(id, t0); !errors.Is(err, ErrNoSession) {
				t.Fatalf("got %v, want ErrNoSession", err)
			}
			// Meanwhile the others' sessions still work.
			for _, o := range []struct{ name, id string }{{"aaron", aarons}, {"zoe", zoes}} {
				if _, err := e.get(o.id, t0); err != nil {
					t.Fatalf("%s's session while alice is %s: %v", o.name, status, err)
				}
			}
			e.exec(`UPDATE users SET status = 'active' WHERE sub = ?`, sub)
			if _, err := e.get(id, t0); !errors.Is(err, ErrNoSession) {
				t.Fatal("session survived its user's deactivation")
			}
		})
	}
}

func TestGetDeletedUser(t *testing.T) {
	e := newEnv(t)
	sub := e.user("alice", "active")
	id := e.create(sub, t0)
	e.exec(`DELETE FROM users WHERE sub = ?`, sub)
	if _, err := e.get(id, t0); !errors.Is(err, ErrNoSession) {
		t.Fatalf("got %v, want ErrNoSession", err)
	}
}

func TestEnd(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.user("alice", "active"), e.user("bob", "active")
	id, other, bobs := e.create(alice, t0), e.create(alice, t0), e.create(bob, t0)
	by := audit.Actor{ID: alice, ClientIP: "10.0.0.2:5555"}
	if err := e.write(func(ctx context.Context, tx *audit.Tx) error { return End(ctx, tx, by, id, "logout") }); err != nil {
		t.Fatal(err)
	}
	// Revoked at once by deleting the row (PRD §5.3).
	if _, err := e.get(id, t0); !errors.Is(err, ErrNoSession) {
		t.Fatalf("ended session still works: %v", err)
	}
	for _, live := range []string{other, bobs} {
		if _, err := e.get(live, t0); err != nil {
			t.Fatalf("End removed another session: %v", err)
		}
	}
	// Ending it again, or a malformed ID, is ErrNoSession and audits nothing.
	for _, v := range []string{id, "nope"} {
		err := e.write(func(ctx context.Context, tx *audit.Tx) error { return End(ctx, tx, by, v, "logout") })
		if !errors.Is(err, ErrNoSession) {
			t.Fatalf("End(%q): %v", v, err)
		}
	}
	want := []string{"session.ended " + alice + " reason=logout count=1"}
	if got := e.actions(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("audit:\n got %v\nwant %v", got, want)
	}
}

func TestEndAll(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.user("alice", "active"), e.user("bob", "active")
	a1, a2, b := e.create(alice, t0), e.create(alice, t0), e.create(bob, t0)
	var n int64
	err := e.write(func(ctx context.Context, tx *audit.Tx) error {
		var err error
		n, err = EndAll(ctx, tx, admin, alice, "admin")
		return err
	})
	if err != nil || n != 2 {
		t.Fatalf("EndAll: %d, %v", n, err)
	}
	for _, id := range []string{a1, a2} {
		if _, err := e.get(id, t0); !errors.Is(err, ErrNoSession) {
			t.Fatal("session survived EndAll")
		}
	}
	if _, err := e.get(b, t0); err != nil {
		t.Fatalf("EndAll removed another user's session: %v", err)
	}
	// No sessions left: nothing ended, nothing audited.
	err = e.write(func(ctx context.Context, tx *audit.Tx) error {
		var err error
		n, err = EndAll(ctx, tx, admin, alice, "admin")
		return err
	})
	if err != nil || n != 0 {
		t.Fatalf("second EndAll: %d, %v", n, err)
	}
	want := []string{"session.ended " + alice + " reason=admin count=2"}
	if got := e.actions(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("audit:\n got %v\nwant %v", got, want)
	}
}

func TestEndAllRollsBackWithCaller(t *testing.T) {
	e := newEnv(t)
	alice := e.user("alice", "active")
	id := e.create(alice, t0)
	boom := errors.New("boom")
	err := e.write(func(ctx context.Context, tx *audit.Tx) error {
		if _, err := EndAll(ctx, tx, admin, alice, "admin"); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if _, err := e.get(id, t0); err != nil {
		t.Fatalf("rolled-back EndAll ended the session: %v", err)
	}
}

// PRD §5.2: removing a passkey ends the user's sessions except the one
// making the change. EndOthers keeps that one only if it is the user's.
func TestEndOthers(t *testing.T) {
	for _, tc := range []struct {
		name  string
		keep  func(own, other string) string
		kept  bool // alice's own session survives
		count int
	}{
		{"own session kept", func(own, _ string) string { return own }, true, 2},
		{"another user's session keeps nothing", func(_, other string) string { return other }, false, 3},
		{"no session keeps nothing", func(string, string) string { return "" }, false, 3},
		{"malformed keeps nothing", func(string, string) string { return "not-a-session" }, false, 3},
		{"unknown keeps nothing", func(own, _ string) string { return strings.Repeat("A", len(own)) }, false, 3},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			alice, bob := e.user("alice", "active"), e.user("bob", "active")
			own, a2, a3 := e.create(alice, t0), e.create(alice, t0), e.create(alice, t0)
			b := e.create(bob, t0)
			var n int64
			err := e.write(func(ctx context.Context, tx *audit.Tx) error {
				var err error
				n, err = EndOthers(ctx, tx, admin, alice, tc.keep(own, b), "passkey_removed")
				return err
			})
			if err != nil || n != int64(tc.count) {
				t.Fatalf("EndOthers: %d, %v; want %d", n, err, tc.count)
			}
			for _, id := range []string{a2, a3} {
				if _, err := e.get(id, t0); !errors.Is(err, ErrNoSession) {
					t.Error("another session of alice survived")
				}
			}
			if _, err := e.get(own, t0); (err == nil) != tc.kept {
				t.Errorf("own session: %v, kept want %v", err, tc.kept)
			}
			if _, err := e.get(b, t0); err != nil {
				t.Errorf("bob's session ended: %v", err)
			}
			want := []string{fmt.Sprintf("session.ended %s reason=passkey_removed count=%d", alice, tc.count)}
			if got := e.actions(); fmt.Sprint(got) != fmt.Sprint(want) {
				t.Errorf("audit:\n got %v\nwant %v", got, want)
			}
		})
	}
}

// Held: only a live session of that very user counts.
func TestHeld(t *testing.T) {
	e := newEnv(t)
	alice, bob := e.user("alice", "active"), e.user("bob", "active")
	a, ended, b := e.create(alice, t0), e.create(alice, t0), e.create(bob, t0)
	e.exec(`DELETE FROM sessions WHERE id_hash = ?`, mustHash(t, ended))
	for _, tc := range []struct {
		name, id string
		want     error
	}{
		{"own", a, nil},
		{"ended", ended, ErrNoSession},
		{"another user's", b, ErrNoSession},
		{"empty", "", ErrNoSession},
		{"malformed", "not-a-session", ErrNoSession},
	} {
		err := e.store.Read(t.Context(), func(tx *sql.Tx) error { return Held(t.Context(), tx, alice, tc.id) })
		if !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
}

// Only the kept session left: nothing ends, nothing is audited.
func TestEndOthersNoneLeft(t *testing.T) {
	e := newEnv(t)
	alice := e.user("alice", "active")
	own := e.create(alice, t0)
	err := e.write(func(ctx context.Context, tx *audit.Tx) error {
		n, err := EndOthers(ctx, tx, admin, alice, own, "passkey_removed")
		if n != 0 {
			t.Errorf("%d ended, want 0", n)
		}
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := e.actions(); len(got) != 0 {
		t.Errorf("audited %v", got)
	}
	if _, err := e.get(own, t0); err != nil {
		t.Errorf("own session: %v", err)
	}
}

func TestCookie(t *testing.T) {
	id := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{9}, 32))
	tests := []struct {
		name string
		c    *http.Cookie
		want []string
	}{
		{"set", Cookie(id, t0), []string{
			CookieName + "=" + id, "Path=/", "HttpOnly", "Secure", "SameSite=Lax",
			"Max-Age=604800", "Expires=" + t0.Add(AbsoluteTimeout).UTC().Format(http.TimeFormat),
		}},
		{"clear", ClearCookie(), []string{
			CookieName + "=", "Path=/", "HttpOnly", "Secure", "SameSite=Lax", "Max-Age=0",
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			http.SetCookie(rec, tt.c)
			got := rec.Header().Get("Set-Cookie")
			if got == "" {
				t.Fatal("cookie dropped as invalid")
			}
			parts := strings.Split(got, "; ")
			for _, w := range tt.want {
				if !contains(parts, w) {
					t.Errorf("Set-Cookie %q lacks %q", got, w)
				}
			}
			// __Host- rules: Secure, Path=/, and no Domain.
			if !strings.HasPrefix(CookieName, "__Host-") || strings.Contains(got, "Domain=") {
				t.Errorf("not a valid __Host- cookie: %q", got)
			}
		})
	}
}

func contains(parts []string, s string) bool {
	for _, p := range parts {
		if p == s {
			return true
		}
	}
	return false
}

// The cookie a browser sends back is accepted by Get.
func TestCookieRoundTrip(t *testing.T) {
	e := newEnv(t)
	sub := e.user("alice", "active")
	id := e.create(sub, t0)
	rec := httptest.NewRecorder()
	http.SetCookie(rec, Cookie(id, t0))
	r := httptest.NewRequest("GET", "https://iam.test/", nil)
	for _, c := range rec.Result().Cookies() {
		r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
	s, err := Get(t.Context(), e.store, t0, r)
	if err != nil || s.UserSub != sub {
		t.Fatalf("got %+v, %v", s, err)
	}
}
