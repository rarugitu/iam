package authn

import (
	"bytes"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
	"uuid"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/store"
)

var (
	admin = audit.Actor{ID: "0193a1b2-0000-7000-8000-0000000000ad", ClientIP: "10.0.0.1:443"}
	t0    = time.Unix(1_800_000_000, 0)
)

type env struct {
	t     *testing.T
	path  string
	store *store.Store
	log   *audit.Log
	logs  *bytes.Buffer
}

func newEnv(t *testing.T) *env {
	t.Helper()
	path := filepath.Join(t.TempDir(), "iam.db")
	s, err := store.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	var buf bytes.Buffer
	l, err := audit.New(bytes.Repeat([]byte{7}, 32),
		slog.New(slog.NewJSONHandler(&buf, nil)), func() time.Time { return t0 })
	if err != nil {
		t.Fatal(err)
	}
	return &env{t: t, path: path, store: s, log: l, logs: &buf}
}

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

// user inserts a user with the given status, no audit entry.
func (e *env) user(name, status string) string {
	e.t.Helper()
	sub := uuid.NewV7().String()
	e.exec(`INSERT INTO users (sub, username, status) VALUES (?, ?, ?)`, sub, name, status)
	return sub
}

func (e *env) issue(sub string, now time.Time) (IssuedLink, error) {
	var l IssuedLink
	err := e.write(func(ctx context.Context, tx *audit.Tx) error {
		var err error
		l, err = IssueLink(ctx, tx, admin, now, sub)
		return err
	})
	return l, err
}

func (e *env) mustIssue(sub string, now time.Time) IssuedLink {
	e.t.Helper()
	l, err := e.issue(sub, now)
	if err != nil {
		e.t.Fatal(err)
	}
	return l
}

// consume redeems token in a committed transaction.
func (e *env) consume(token string, now time.Time) (Link, error) {
	var l Link
	err := e.write(func(ctx context.Context, tx *audit.Tx) error {
		var err error
		l, err = ConsumeLink(ctx, tx, now, token)
		return err
	})
	return l, err
}

func (e *env) verify() {
	e.t.Helper()
	if n := int64(e.count(`SELECT count(*) FROM audit_log`)); n > 0 {
		if err := e.log.Verify(e.t.Context(), e.store, 1, n); err != nil {
			e.t.Errorf("audit chain: %v", err)
		}
	}
}

func TestIssueLink(t *testing.T) {
	for _, tc := range []struct {
		status string
		kind   string
		ttl    time.Duration
	}{
		{rbac.StatusInvited, LinkEnroll, 24 * time.Hour},
		{rbac.StatusActive, LinkReenroll, time.Hour},
	} {
		t.Run(tc.status, func(t *testing.T) {
			e := newEnv(t)
			sub := e.user("alice", tc.status)
			l := e.mustIssue(sub, t0)
			if l.Kind != tc.kind || !l.ExpiresAt.Equal(t0.Add(tc.ttl)) {
				t.Errorf("link = %s until %v, want %s until %v", l.Kind, l.ExpiresAt, tc.kind, t0.Add(tc.ttl))
			}
			raw, err := base64.RawURLEncoding.Strict().DecodeString(l.Token)
			if err != nil || len(raw) != 32 {
				t.Fatalf("token %q: %d bytes, %v; want 32 base64url bytes", l.Token, len(raw), err)
			}
			// Only the SHA-256 is stored (PRD §6).
			sum := sha256.Sum256(raw)
			if n := e.count(`SELECT count(*) FROM invites WHERE user_sub = ? AND token_hash = ? AND kind = ? AND expires_at = ?`,
				sub, sum[:], tc.kind, t0.Add(tc.ttl).Unix()); n != 1 {
				t.Error("invites row doesn't hold the token's SHA-256, kind and expiry")
			}
			var action, target, details string
			err = e.store.Read(t.Context(), func(tx *sql.Tx) error {
				return tx.QueryRowContext(t.Context(), `SELECT action, target, details FROM audit_log`).
					Scan(&action, &target, &details)
			})
			if err != nil {
				t.Fatal(err)
			}
			if action != "link.issued" || target != sub || !strings.HasPrefix(details, "kind="+tc.kind+" ") {
				t.Errorf("audit = %q %q %q", action, target, details)
			}
			// The token never reaches the audit log or slog (PRD §6).
			if strings.Contains(details, l.Token) || strings.Contains(e.logs.String(), l.Token) {
				t.Error("token leaked into the audit log or slog")
			}
			e.verify()
		})
	}
}

// Two links never share a token.
func TestIssueLinkTokensDiffer(t *testing.T) {
	e := newEnv(t)
	a, b := e.user("a", rbac.StatusInvited), e.user("b", rbac.StatusInvited)
	if e.mustIssue(a, t0).Token == e.mustIssue(b, t0).Token {
		t.Error("two links got the same token")
	}
}

// No links for disabled users (PRD §5.1); unknown users are not found.
func TestIssueLinkRefused(t *testing.T) {
	e := newEnv(t)
	for name, tc := range map[string]struct {
		sub  string
		want error
	}{
		"disabled": {e.user("dis", rbac.StatusDisabled), ErrLinkDisabledUser},
		"unknown":  {uuid.NewV7().String(), rbac.ErrNotFound},
	} {
		if _, err := e.issue(tc.sub, t0); !errors.Is(err, tc.want) {
			t.Errorf("%s: err = %v, want %v", name, err, tc.want)
		}
	}
	if n := e.count(`SELECT count(*) FROM invites`) + e.count(`SELECT count(*) FROM audit_log`); n != 0 {
		t.Errorf("refused issues left %d rows", n)
	}
}

func TestConsumeLink(t *testing.T) {
	e := newEnv(t)
	sub := e.user("alice", rbac.StatusInvited)
	l := e.mustIssue(sub, t0)
	got, err := e.consume(l.Token, t0.Add(time.Minute))
	if err != nil {
		t.Fatal(err)
	}
	if got != (Link{UserSub: sub, Username: "alice", Kind: LinkEnroll}) {
		t.Errorf("link = %+v", got)
	}
	if n := e.count(`SELECT count(*) FROM invites`); n != 0 {
		t.Errorf("invites = %d after consume, want 0", n)
	}
	// Single use.
	if _, err := e.consume(l.Token, t0.Add(2*time.Minute)); !errors.Is(err, ErrInvalidLink) {
		t.Errorf("reuse: err = %v, want ErrInvalidLink", err)
	}
	// Consuming records nothing itself: the caller audits the enrollment.
	if n := e.count(`SELECT count(*) FROM audit_log WHERE action <> 'link.issued'`); n != 0 {
		t.Errorf("consume appended %d audit entries", n)
	}
}

// Expiry by injected clock: 24 h for enroll, 1 h for re-enroll (PRD §5.2).
func TestConsumeLinkExpiry(t *testing.T) {
	for _, tc := range []struct {
		status string
		ttl    time.Duration
	}{
		{rbac.StatusInvited, 24 * time.Hour},
		{rbac.StatusActive, time.Hour},
	} {
		t.Run(tc.status, func(t *testing.T) {
			for _, at := range []struct {
				name string
				d    time.Duration
				ok   bool
			}{
				{"one second before", tc.ttl - time.Second, true},
				{"at expiry", tc.ttl, false},
				{"after expiry", tc.ttl + time.Hour, false},
			} {
				t.Run(at.name, func(t *testing.T) {
					e := newEnv(t)
					l := e.mustIssue(e.user("alice", tc.status), t0)
					_, err := e.consume(l.Token, t0.Add(at.d))
					if at.ok && err != nil {
						t.Errorf("err = %v, want success", err)
					}
					if !at.ok && !errors.Is(err, ErrInvalidLink) {
						t.Errorf("err = %v, want ErrInvalidLink", err)
					}
				})
			}
		})
	}
}

// Issuing a link revokes the earlier unused one (PRD §5.1), also across
// kinds: an active user's re-enroll link replaces a leftover invite.
func TestReissueRevokes(t *testing.T) {
	e := newEnv(t)
	sub := e.user("alice", rbac.StatusInvited)
	first := e.mustIssue(sub, t0)
	second := e.mustIssue(sub, t0.Add(time.Minute))
	if _, err := e.consume(first.Token, t0.Add(2*time.Minute)); !errors.Is(err, ErrInvalidLink) {
		t.Errorf("revoked link: err = %v, want ErrInvalidLink", err)
	}
	e.exec(`UPDATE users SET status = 'active' WHERE sub = ?`, sub)
	third := e.mustIssue(sub, t0.Add(3*time.Minute))
	if _, err := e.consume(second.Token, t0.Add(4*time.Minute)); !errors.Is(err, ErrInvalidLink) {
		t.Errorf("revoked invite: err = %v, want ErrInvalidLink", err)
	}
	if n := e.count(`SELECT count(*) FROM invites WHERE user_sub = ?`, sub); n != 1 {
		t.Errorf("invites = %d, want 1", n)
	}
	got, err := e.consume(third.Token, t0.Add(5*time.Minute))
	if err != nil || got.Kind != LinkReenroll {
		t.Errorf("latest link: %+v, %v; want a re-enroll link", got, err)
	}
	if n := e.count(`SELECT count(*) FROM audit_log WHERE action = 'link.issued'`); n != 3 {
		t.Errorf("link.issued entries = %d, want 3", n)
	}
	e.verify()
}

// A disabled user's link is unusable: disabling revokes it (M1.07), and
// even a row left behind is refused.
func TestConsumeLinkDisabledUser(t *testing.T) {
	e := newEnv(t)
	sub := e.user("alice", rbac.StatusActive)
	l := e.mustIssue(sub, t0)
	err := e.write(func(ctx context.Context, tx *audit.Tx) error { return rbac.DisableUser(ctx, tx, admin, sub) })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.consume(l.Token, t0); !errors.Is(err, ErrInvalidLink) {
		t.Errorf("after disable: err = %v, want ErrInvalidLink", err)
	}

	other := e.user("bob", rbac.StatusInvited)
	l = e.mustIssue(other, t0)
	e.exec(`UPDATE users SET status = 'disabled' WHERE sub = ?`, other) // bypass DisableUser
	if _, err := e.consume(l.Token, t0); !errors.Is(err, ErrInvalidLink) {
		t.Errorf("leftover row: err = %v, want ErrInvalidLink", err)
	}
}

// Deleting the user deletes the link with it.
func TestConsumeLinkDeletedUser(t *testing.T) {
	e := newEnv(t)
	sub := e.user("alice", rbac.StatusInvited)
	l := e.mustIssue(sub, t0)
	e.exec(`DELETE FROM users WHERE sub = ?`, sub)
	if _, err := e.consume(l.Token, t0); !errors.Is(err, ErrInvalidLink) {
		t.Errorf("err = %v, want ErrInvalidLink", err)
	}
}

func TestConsumeLinkMalformed(t *testing.T) {
	e := newEnv(t)
	l := e.mustIssue(e.user("alice", rbac.StatusInvited), t0)
	raw, _ := base64.RawURLEncoding.DecodeString(l.Token)
	for name, tok := range map[string]string{
		"empty":       "",
		"padded":      l.Token + "=",
		"not base64":  strings.Repeat("!", 43),
		"too short":   l.Token[:42],
		"too long":    base64.RawURLEncoding.EncodeToString(append(raw, 0)),
		"whitespace":  " " + l.Token,
		"other token": base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{1}, 32)),
		"hash itself": func() string { h := sha256.Sum256(raw); return base64.RawURLEncoding.EncodeToString(h[:]) }(),
	} {
		if _, err := e.consume(tok, t0); !errors.Is(err, ErrInvalidLink) {
			t.Errorf("%s: err = %v, want ErrInvalidLink", name, err)
		}
	}
	// None of them consumed the real link.
	if _, err := e.consume(l.Token, t0); err != nil {
		t.Errorf("real link after bad attempts: %v", err)
	}
}

// A consume rolled back with its caller (failed enrollment) leaves the link
// usable.
func TestConsumeLinkRollsBack(t *testing.T) {
	e := newEnv(t)
	l := e.mustIssue(e.user("alice", rbac.StatusInvited), t0)
	boom := errors.New("passkey rejected")
	err := e.write(func(ctx context.Context, tx *audit.Tx) error {
		if _, err := ConsumeLink(ctx, tx, t0, l.Token); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v", err)
	}
	if _, err := e.consume(l.Token, t0); err != nil {
		t.Errorf("link after rollback: %v", err)
	}
}

// Two processes (server and CLI style, separate stores on one file) racing
// to redeem one link: exactly one wins.
func TestConsumeLinkConcurrent(t *testing.T) {
	e := newEnv(t)
	l := e.mustIssue(e.user("alice", rbac.StatusInvited), t0)
	s2, err := store.Open(t.Context(), e.path)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	var wg sync.WaitGroup
	errs := make([]error, 4)
	for i := range errs {
		s := e.store
		if i%2 == 1 {
			s = s2
		}
		wg.Go(func() {
			errs[i] = e.log.Write(t.Context(), s, func(tx *audit.Tx) error {
				_, err := ConsumeLink(t.Context(), tx, t0, l.Token)
				return err
			})
		})
	}
	wg.Wait()
	wins := 0
	for _, err := range errs {
		switch {
		case err == nil:
			wins++
		case !errors.Is(err, ErrInvalidLink):
			t.Errorf("unexpected error: %v", err)
		}
	}
	if wins != 1 {
		t.Errorf("%d redeemers succeeded, want exactly 1", wins)
	}
}
