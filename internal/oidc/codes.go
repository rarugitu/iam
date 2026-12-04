package oidc

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"fmt"
	"time"
)

// CodeTTL is the authorization code lifetime (PRD §5.5): a constant, not a
// setting.
const CodeTTL = 60 * time.Second

// codeSize is the number of random bytes in a code (iam-conventions: bearer
// secrets are 32 random bytes, base64url).
const codeSize = 32

// newCode stores a single-use authorization code for req, issued to sub
// whose last passkey ceremony was at authTime, and returns it. Only its
// SHA-256 is stored (PRD §6); /token consumes it. Expired codes are swept
// in the same transaction, so unused ones don't pile up.
func (o *OIDC) newCode(ctx context.Context, req authRequest, sub string, authTime time.Time) (string, error) {
	raw := make([]byte, codeSize)
	rand.Read(raw) // crypto/rand.Read never fails (Go ≥ 1.24)
	hash := sha256.Sum256(raw)
	now := o.now()
	err := o.store.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM auth_codes WHERE expires_at <= ?`, now.Unix()); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `
			INSERT INTO auth_codes (code_hash, client_id, redirect_uri, user_sub, scope, nonce, code_challenge, auth_time, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			hash[:], req.ClientID, req.RedirectURI, sub, req.Scope, req.Nonce, req.CodeChallenge,
			authTime.Unix(), now.Add(CodeTTL).Unix())
		return err
	})
	if err != nil {
		return "", fmt.Errorf("oidc: store code: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
