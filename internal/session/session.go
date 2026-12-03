// Package session holds iam's server-side sessions (PRD §5.3): a row per
// session keyed by the SHA-256 of a random ID that lives only in a
// __Host- cookie, with idle and absolute expiry and revocation by deleting
// the row.
package session

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/store"
)

// Session lifetimes (PRD §5.3): constants, not settings.
const (
	IdleTimeout     = 8 * time.Hour
	AbsoluteTimeout = 7 * 24 * time.Hour
)

// CookieName is the session cookie. The __Host- prefix makes browsers
// refuse it unless it is Secure, has Path=/ and no Domain (PRD §5.3).
const CookieName = "__Host-iam_session"

// idSize is the number of random bytes in a session ID (iam-conventions:
// bearer secrets are 32 random bytes, base64url).
const idSize = 32

// ErrNoSession covers a missing, malformed, unknown, ended or expired
// session and one whose user is no longer active. Callers treat them all
// as "not signed in".
var ErrNoSession = errors.New("session: not signed in")

// Session is a live session. The ID itself is never part of it: only the
// cookie holds the bearer secret.
type Session struct {
	UserSub    string
	AuthTime   time.Time // the last passkey ceremony
	LastActive time.Time // this request
	CreatedAt  time.Time
}

// Create starts a session for sub after a passkey ceremony at now and
// returns its ID, the cookie value: show it only via Cookie and never log
// it. Every login calls Create, so every login gets a new ID (PRD §5.3);
// the caller ends the session the browser presented before, if any. Create
// runs in the caller's transaction (the one that audits the login or
// enrollment) and, since logins are rare, also deletes every expired
// session so abandoned rows don't pile up.
func Create(ctx context.Context, tx *sql.Tx, now time.Time, sub string) (string, error) {
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM sessions WHERE last_active <= ? OR created_at <= ?`,
		now.Add(-IdleTimeout).Unix(), now.Add(-AbsoluteTimeout).Unix()); err != nil {
		return "", fmt.Errorf("session: create: %w", err)
	}
	raw := make([]byte, idSize)
	rand.Read(raw) // crypto/rand.Read never fails (Go ≥ 1.24)
	hash := sha256.Sum256(raw)
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO sessions (id_hash, user_sub, auth_time, last_active, created_at) VALUES (?, ?, ?, ?, ?)`,
		hash[:], sub, now.Unix(), now.Unix(), now.Unix()); err != nil {
		return "", fmt.Errorf("session: create: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// Get returns the session r presents and records this request as its
// latest activity (PRD §5.3: any request that presents the session counts,
// silent renewal included). A session is expired once IdleTimeout has
// passed since its last activity or AbsoluteTimeout since its creation,
// both counted to the second; an expired row is deleted when presented.
// It returns ErrNoSession when r has no live session; the caller should
// then send ClearCookie if r carried a cookie.
func Get(ctx context.Context, s *store.Store, now time.Time, r *http.Request) (Session, error) {
	c, err := r.Cookie(CookieName)
	if err != nil {
		return Session{}, ErrNoSession
	}
	hash, ok := idHash(c.Value)
	if !ok {
		return Session{}, ErrNoSession
	}
	var sess Session
	live := false
	err = s.Write(ctx, func(tx *sql.Tx) error {
		var authTime, createdAt int64
		// One statement checks expiry and the user's status and records the
		// activity, so a session can't be revived between check and update.
		// Disabling and re-enrolling already delete sessions; the status
		// check is defence in depth (PRD §5.1).
		err := tx.QueryRowContext(ctx, `
			UPDATE sessions SET last_active = ?1
			WHERE id_hash = ?2 AND last_active > ?3 AND created_at > ?4
			  AND user_sub IN (SELECT sub FROM users WHERE status = 'active')
			RETURNING user_sub, auth_time, created_at`,
			now.Unix(), hash, now.Add(-IdleTimeout).Unix(), now.Add(-AbsoluteTimeout).Unix()).
			Scan(&sess.UserSub, &authTime, &createdAt)
		if errors.Is(err, sql.ErrNoRows) {
			// Unknown, expired or inactive user: drop whatever row is left,
			// and commit that, so the session can't come back later.
			if _, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE id_hash = ?`, hash); err != nil {
				return fmt.Errorf("session: get: %w", err)
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("session: get: %w", err)
		}
		sess.AuthTime = time.Unix(authTime, 0)
		sess.CreatedAt = time.Unix(createdAt, 0)
		sess.LastActive = time.Unix(now.Unix(), 0)
		live = true
		return nil
	})
	if err != nil {
		return Session{}, err
	}
	if !live {
		return Session{}, ErrNoSession
	}
	return sess, nil
}

// End revokes the session with the given ID by deleting its row and audits
// session.ended with the reason against its user. Reasons: "logout" (PRD
// §5.3) and "signin", a sign-in in the same browser replacing the session
// it presented (every sign-in gets a new ID). It returns ErrNoSession if
// there was no such session; nothing is audited then.
func End(ctx context.Context, tx *audit.Tx, by audit.Actor, id, reason string) error {
	hash, ok := idHash(id)
	if !ok {
		return ErrNoSession
	}
	var sub string
	err := tx.QueryRowContext(ctx,
		`DELETE FROM sessions WHERE id_hash = ? RETURNING user_sub`, hash).Scan(&sub)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrNoSession
	}
	if err != nil {
		return fmt.Errorf("session: end: %w", err)
	}
	return tx.Record(ctx, by, "session.ended", sub, "reason="+reason+" count=1")
}

// EndAll revokes every session of the user (PRD §5.3: admin "end
// sessions", re-enrollment) and audits session.ended with the reason when
// there was at least one. It returns how many ended.
func EndAll(ctx context.Context, tx *audit.Tx, by audit.Actor, sub, reason string) (int64, error) {
	res, err := tx.ExecContext(ctx, `DELETE FROM sessions WHERE user_sub = ?`, sub)
	if err != nil {
		return 0, fmt.Errorf("session: end all: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("session: end all: %w", err)
	}
	if n == 0 {
		return 0, nil
	}
	details := fmt.Sprintf("reason=%s count=%d", reason, n)
	return n, tx.Record(ctx, by, "session.ended", sub, details)
}

// Cookie is the Set-Cookie for a session created at now with the given ID
// (PRD §5.3): __Host-, HttpOnly, Secure, SameSite=Lax, Path=/. It expires
// when the absolute timeout would end the session anyway.
func Cookie(id string, now time.Time) *http.Cookie {
	return &http.Cookie{
		Name:     CookieName,
		Value:    id,
		Path:     "/",
		Expires:  now.Add(AbsoluteTimeout).UTC(),
		MaxAge:   int(AbsoluteTimeout / time.Second),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

// ClearCookie is the Set-Cookie that removes the session cookie: send it
// after logout and when a presented session is no longer live.
func ClearCookie() *http.Cookie {
	return &http.Cookie{
		Name:     CookieName,
		Path:     "/",
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	}
}

// idHash decodes a session ID and returns the SHA-256 stored for it. Only
// the canonical encoding of exactly idSize bytes is accepted.
func idHash(id string) ([]byte, bool) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(id)
	if err != nil || len(raw) != idSize {
		return nil, false
	}
	h := sha256.Sum256(raw)
	return h[:], true
}
