// Package authn holds iam's passkey authentication (PRD §5.2): enrollment
// and re-enroll links, WebAuthn ceremonies and self-service passkeys.
package authn

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/rbac"
)

// Link kinds, as stored in invites.kind (PRD §5.2).
const (
	LinkEnroll   = "enroll"
	LinkReenroll = "reenroll"
)

// Link lifetimes (PRD §5.2): constants, not settings.
const (
	EnrollLinkTTL   = 24 * time.Hour
	ReenrollLinkTTL = time.Hour
)

// tokenSize is the number of random bytes in a link token: 256 bits, above
// the ≥ 128 bits PRD §5.2 asks for.
const tokenSize = 32

var (
	// ErrLinkDisabledUser: no links for disabled users (PRD §5.1).
	ErrLinkDisabledUser = errors.New("authn: disabled users can't get a link")
	// ErrInvalidLink covers a malformed, unknown, used, revoked or expired
	// token, and a link whose user has since been disabled. Callers show one
	// message for all of them.
	ErrInvalidLink = errors.New("authn: the link is invalid or has expired")
)

// IssuedLink is a freshly issued link. Token is the only copy of the bearer
// secret: show it to the admin as <issuer>/enroll#<token> and never log it.
type IssuedLink struct {
	Token     string
	Kind      string
	ExpiresAt time.Time
}

// Link is a consumed link: whose it was and what it allows.
type Link struct {
	UserSub  string
	Username string
	Kind     string
}

// IssueLink issues a single-use link for the user and revokes any earlier
// unused one (PRD §5.1, §5.2). The kind follows the user's status: an
// invited user gets an enrollment link (24 h), an active user a re-enroll
// link (1 h) that replaces their passkeys when used. Disabled users get
// none. The issue is audited as link.issued in the caller's transaction.
func IssueLink(ctx context.Context, tx *audit.Tx, by audit.Actor, now time.Time, sub string) (IssuedLink, error) {
	var status string
	err := tx.QueryRowContext(ctx, `SELECT status FROM users WHERE sub = ?`, sub).Scan(&status)
	if errors.Is(err, sql.ErrNoRows) {
		return IssuedLink{}, rbac.ErrNotFound
	}
	if err != nil {
		return IssuedLink{}, fmt.Errorf("authn: issue link: %w", err)
	}
	var l IssuedLink
	switch status {
	case rbac.StatusInvited:
		l.Kind, l.ExpiresAt = LinkEnroll, now.Add(EnrollLinkTTL)
	case rbac.StatusActive:
		l.Kind, l.ExpiresAt = LinkReenroll, now.Add(ReenrollLinkTTL)
	default:
		return IssuedLink{}, ErrLinkDisabledUser
	}
	raw := make([]byte, tokenSize)
	rand.Read(raw) // crypto/rand.Read never fails (Go ≥ 1.24)
	l.Token = base64.RawURLEncoding.EncodeToString(raw)
	hash := sha256.Sum256(raw)
	// One row per user: replacing it revokes the earlier unused link.
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO invites (user_sub, token_hash, kind, expires_at) VALUES (?, ?, ?, ?)
		ON CONFLICT (user_sub) DO UPDATE SET
			token_hash = excluded.token_hash, kind = excluded.kind, expires_at = excluded.expires_at`,
		sub, hash[:], l.Kind, l.ExpiresAt.Unix()); err != nil {
		return IssuedLink{}, fmt.Errorf("authn: issue link: %w", err)
	}
	details := fmt.Sprintf("kind=%s expires_at=%d", l.Kind, l.ExpiresAt.Unix())
	if err := tx.Record(ctx, by, "link.issued", sub, details); err != nil {
		return IssuedLink{}, err
	}
	return l, nil
}

// ConsumeLink redeems token: it deletes the link and returns whose it was
// (PRD §5.2). Call it in the transaction that stores the passkey, so a
// failed enrollment rolls the link back and a successful one can't be
// replayed. A link expires at its expires_at second. ConsumeLink records no
// audit entry: the caller records the enrollment it completes.
func ConsumeLink(ctx context.Context, tx *audit.Tx, now time.Time, token string) (Link, error) {
	hash, ok := tokenHash(token)
	if !ok {
		return Link{}, ErrInvalidLink
	}
	var l Link
	var expiresAt int64
	// DELETE … RETURNING consumes atomically: of two redeemers, only one
	// gets the row. An expired row is deleted too; it was useless anyway.
	err := tx.QueryRowContext(ctx,
		`DELETE FROM invites WHERE token_hash = ? RETURNING user_sub, kind, expires_at`, hash).
		Scan(&l.UserSub, &l.Kind, &expiresAt)
	if errors.Is(err, sql.ErrNoRows) {
		return Link{}, ErrInvalidLink
	}
	if err != nil {
		return Link{}, fmt.Errorf("authn: consume link: %w", err)
	}
	if now.Unix() >= expiresAt {
		return Link{}, ErrInvalidLink
	}
	var status string
	if err := tx.QueryRowContext(ctx,
		`SELECT username, status FROM users WHERE sub = ?`, l.UserSub).Scan(&l.Username, &status); err != nil {
		return Link{}, fmt.Errorf("authn: consume link: %w", err)
	}
	// Disabling revokes links, so this is defence in depth (PRD §5.1).
	if status == rbac.StatusDisabled {
		return Link{}, ErrInvalidLink
	}
	return l, nil
}

// tokenHash decodes a link token and returns the SHA-256 stored for it.
// Only the canonical encoding of exactly tokenSize bytes is accepted.
func tokenHash(token string) ([]byte, bool) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(token)
	if err != nil || len(raw) != tokenSize {
		return nil, false
	}
	h := sha256.Sum256(raw)
	return h[:], true
}
