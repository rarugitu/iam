package authn

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/rbac"
)

var (
	// ErrUnknownPasskey: no stored passkey has the credential ID, or the
	// user handle the authenticator sent isn't its owner's. Failures with
	// unknown passkeys go to slog only (PRD §5.8).
	ErrUnknownPasskey = errors.New("authn: unknown passkey")
	// ErrUserNotActive: the passkey verified, but its user is disabled or
	// still invited (PRD §5.1), so the login is refused.
	ErrUserNotActive = errors.New("authn: the user is not active")
)

// PasskeyOwner finds the user who owns the passkey with credential ID id
// for a usernameless login (PRD §5.2): the authenticator sends the user
// handle ([]byte(sub)), and it must name the passkey's owner. It returns
// the user with every stored passkey (go-webauthn verifies against the one
// with this ID), whatever their status: Login refuses inactive users after
// the passkey has verified, so that refusal is audited.
//
// Errors: ErrUnknownPasskey.
func PasskeyOwner(ctx context.Context, tx *sql.Tx, id, userHandle []byte) (*User, error) {
	u := &User{}
	err := tx.QueryRowContext(ctx, `
		SELECT u.sub, u.username FROM passkeys p
		JOIN users u ON u.sub = p.user_sub
		WHERE p.credential_id = ?`, id).Scan(&u.Sub, &u.Username)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrUnknownPasskey
	}
	if err != nil {
		return nil, fmt.Errorf("authn: passkey owner: %w", err)
	}
	if !bytes.Equal(userHandle, u.WebAuthnID()) {
		return nil, ErrUnknownPasskey
	}
	rows, err := tx.QueryContext(ctx, `
		SELECT credential_id, public_key, sign_count, backup_eligible
		FROM passkeys WHERE user_sub = ? ORDER BY id`, u.Sub)
	if err != nil {
		return nil, fmt.Errorf("authn: passkey owner: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var c webauthn.Credential
		var count int64
		if err := rows.Scan(&c.ID, &c.PublicKey, &count, &c.Flags.BackupEligible); err != nil {
			return nil, fmt.Errorf("authn: passkey owner: %w", err)
		}
		c.Authenticator.SignCount = uint32(count)
		u.Credentials = append(u.Credentials, c)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("authn: passkey owner: %w", err)
	}
	return u, nil
}

// Login records a verified login with passkey cred by sub in tx (PRD §5.2,
// §5.8): it checks again, inside the write transaction, that the passkey
// is still sub's and sub is active, stores the sign counter and audits
// login.succeeded with the user as actor. The caller creates the session in
// the same tx.
//
// The stored counter never goes down: a decrease (logged by the caller,
// not blocked) and a counter of 0 leave it as it is, and of two concurrent
// logins the higher count wins.
//
// Errors: ErrUnknownPasskey (removed since the ceremony started),
// ErrUserNotActive (audited as login.failed: the caller returns nil from
// its Write fn so the entry is committed, and creates no session).
func Login(ctx context.Context, tx *audit.Tx, clientIP string, sub string, cred *webauthn.Credential) error {
	var passkey int64
	var status string
	err := tx.QueryRowContext(ctx, `
		SELECT p.id, u.status FROM passkeys p JOIN users u ON u.sub = p.user_sub
		WHERE p.credential_id = ? AND p.user_sub = ?`, cred.ID, sub).Scan(&passkey, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrUnknownPasskey
	}
	if err != nil {
		return fmt.Errorf("authn: login: %w", err)
	}
	by := audit.Actor{ID: sub, ClientIP: clientIP}
	if status != rbac.StatusActive {
		details := fmt.Sprintf("reason=%s passkey=%d", status, passkey)
		if err := tx.Record(ctx, by, "login.failed", sub, details); err != nil {
			return err
		}
		return ErrUserNotActive
	}
	if _, err := tx.ExecContext(ctx,
		`UPDATE passkeys SET sign_count = max(sign_count, ?) WHERE id = ?`,
		int64(cred.Authenticator.SignCount), passkey); err != nil {
		return fmt.Errorf("authn: login: %w", err)
	}
	return tx.Record(ctx, by, "login.succeeded", sub, fmt.Sprintf("passkey=%d", passkey))
}

// LoginRejected audits a login whose passkey is registered to sub but whose
// assertion failed verification (PRD §5.8: failures with a registered
// passkey are audited). The actor is system, not sub: nothing proved the
// request came from sub.
func LoginRejected(ctx context.Context, tx *audit.Tx, clientIP string, sub string) error {
	by := audit.Actor{ID: audit.ActorSystem, ClientIP: clientIP}
	return tx.Record(ctx, by, "login.failed", sub, "reason=rejected")
}
