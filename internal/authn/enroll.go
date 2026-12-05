package authn

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/session"
)

// ErrPasskeyRegistered: the credential ID is already stored, for this or
// another user. Credential IDs are unique (PRD §5.2: a passkey belongs to
// one user).
var ErrPasskeyRegistered = errors.New("authn: this passkey is already registered")

// User is a user as WebAuthn sees them. The user handle is the sub's text
// form (36 bytes, within WebAuthn's 64-byte limit), so a discoverable login
// names the user without a lookup table. Name and display name are the
// username: it is what passkey prompts show (PRD §5.1).
type User struct {
	Sub         string
	Username    string
	Credentials []webauthn.Credential
}

func (u *User) WebAuthnID() []byte                         { return []byte(u.Sub) }
func (u *User) WebAuthnName() string                       { return u.Username }
func (u *User) WebAuthnDisplayName() string                { return u.Username }
func (u *User) WebAuthnCredentials() []webauthn.Credential { return u.Credentials }

// LookupLink returns whose link token is without consuming it, so the
// enrollment page can show the username being enrolled (PRD §5.2) and the
// registration ceremony can be started for that user. It returns
// ErrInvalidLink for every token ConsumeLink would refuse.
func LookupLink(ctx context.Context, tx *sql.Tx, now time.Time, token string) (Link, error) {
	hash, ok := tokenHash(token)
	if !ok {
		return Link{}, ErrInvalidLink
	}
	var l Link
	err := tx.QueryRowContext(ctx, `
		SELECT i.user_sub, i.kind, u.username FROM invites i
		JOIN users u ON u.sub = i.user_sub
		WHERE i.token_hash = ? AND i.expires_at > ? AND u.status <> 'disabled'`,
		hash, now.Unix()).Scan(&l.UserSub, &l.Kind, &l.Username)
	if errors.Is(err, sql.ErrNoRows) {
		return Link{}, ErrInvalidLink
	}
	if err != nil {
		return Link{}, fmt.Errorf("authn: look up link: %w", err)
	}
	return l, nil
}

// Enroll redeems the link token and stores cred, verified by a
// registration ceremony started for sub, as the user's passkey, all in tx
// (PRD §5.2). The token is consumed in the transaction that stores the
// passkey, so a failure leaves the link usable. An enrollment link makes an
// invited user active; a re-enroll link first deletes all the user's
// passkeys and sessions. The enrollment is audited as user.enrolled with
// the user as actor. The caller signs the user in within the same tx.
//
// The passkey is named name, which the page sends in its own language
// (LANG §5.9) and which must pass the rename rules; it is checked before
// anything is touched.
//
// Errors: ErrInvalidPasskeyName, ErrInvalidLink (also when the link isn't
// sub's), and ErrPasskeyRegistered.
func Enroll(ctx context.Context, tx *audit.Tx, clientIP string, now time.Time, token, sub string, cred *webauthn.Credential, name string) (Link, error) {
	name, ok := passkeyName(name)
	if !ok {
		return Link{}, ErrInvalidPasskeyName
	}
	l, err := ConsumeLink(ctx, tx, now, token)
	if err != nil {
		return Link{}, err
	}
	// The ceremony was started for sub; a link that isn't sub's (re-issued
	// tokens can't collide, so this is defence in depth) rolls back.
	if l.UserSub != sub {
		return Link{}, ErrInvalidLink
	}
	by := audit.Actor{ID: sub, ClientIP: clientIP}
	var removed int64
	if l.Kind == LinkReenroll {
		res, err := tx.ExecContext(ctx, `DELETE FROM passkeys WHERE user_sub = ?`, sub)
		if err != nil {
			return Link{}, fmt.Errorf("authn: enroll: %w", err)
		}
		if removed, err = res.RowsAffected(); err != nil {
			return Link{}, fmt.Errorf("authn: enroll: %w", err)
		}
		if _, err := session.EndAll(ctx, tx, by, sub, "reenroll"); err != nil {
			return Link{}, err
		}
	}
	if _, err := storePasskey(ctx, tx, now, sub, cred, name); err != nil {
		return Link{}, err
	}
	// ConsumeLink refuses disabled users, so this is invited → active
	// (PRD §5.1) or active staying active.
	if _, err := tx.ExecContext(ctx,
		`UPDATE users SET status = ? WHERE sub = ?`, rbac.StatusActive, sub); err != nil {
		return Link{}, fmt.Errorf("authn: enroll: %w", err)
	}
	details := fmt.Sprintf("kind=%s passkeys_removed=%d", l.Kind, removed)
	if err := tx.Record(ctx, by, "user.enrolled", sub, details); err != nil {
		return Link{}, err
	}
	return l, nil
}

// CredentialStored reports whether the credential in a registration
// response (navigator.credentials.create as JSON) is already stored, for
// any user. A response it can't read isn't. The finish handlers ask before
// refusing a used-up ceremony or link: the same finish request sent twice
// (a response lost after the commit, which the browser or a proxy resends)
// finds both used up by the first, which stored the passkey. The page
// tells the device to drop a passkey iam refused (PRD §5.2), so a stored
// one must get ErrPasskeyRegistered's answer instead.
func CredentialStored(ctx context.Context, tx *sql.Tx, response []byte) (bool, error) {
	var r struct {
		RawID string `json:"rawId"`
	}
	if json.Unmarshal(response, &r) != nil {
		return false, nil
	}
	id, err := base64.RawURLEncoding.DecodeString(r.RawID)
	if err != nil || len(id) == 0 {
		return false, nil
	}
	var stored bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM passkeys WHERE credential_id = ?)`, id).Scan(&stored); err != nil {
		return false, fmt.Errorf("authn: credential stored: %w", err)
	}
	return stored, nil
}

// storePasskey inserts a verified credential for sub and returns its row
// ID. It stores what login needs: the COSE public key, the sign counter
// and the backup-eligible flag (go-webauthn refuses an assertion whose BE
// flag differs).
func storePasskey(ctx context.Context, tx *audit.Tx, now time.Time, sub string, cred *webauthn.Credential, name string) (int64, error) {
	// Inside BEGIN IMMEDIATE nobody can insert between check and insert.
	var taken bool
	if err := tx.QueryRowContext(ctx,
		`SELECT EXISTS (SELECT 1 FROM passkeys WHERE credential_id = ?)`, cred.ID).Scan(&taken); err != nil {
		return 0, fmt.Errorf("authn: store passkey: %w", err)
	}
	if taken {
		return 0, ErrPasskeyRegistered
	}
	var id int64
	if err := tx.QueryRowContext(ctx, `
		INSERT INTO passkeys (credential_id, user_sub, public_key, sign_count, backup_eligible, name, created_at)
		VALUES (?, ?, ?, ?, ?, ?, ?) RETURNING id`,
		cred.ID, sub, cred.PublicKey, int64(cred.Authenticator.SignCount),
		cred.Flags.BackupEligible, name, now.Unix()).Scan(&id); err != nil {
		return 0, fmt.Errorf("authn: store passkey: %w", err)
	}
	return id, nil
}
