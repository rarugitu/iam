package authn

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/session"
)

// MaxPasskeys is the most passkeys a user can have (PRD §5.1): a constant,
// not a setting.
const MaxPasskeys = 10

// MaxPasskeyNameLen is the longest passkey name, in characters. The PRD
// sets no limit; this is input validation that keeps names readable in a
// list, not a setting.
const MaxPasskeyNameLen = 64

var (
	// ErrTooManyPasskeys: the user already has MaxPasskeys passkeys.
	ErrTooManyPasskeys = errors.New("authn: the user already has the maximum number of passkeys")
	// ErrLastPasskey: a user's last passkey can't be removed by the user
	// (PRD §5.2), nor by an admin while the user is active (§5.1).
	ErrLastPasskey = errors.New("authn: the last passkey can't be removed")
	// ErrInvalidPasskeyName: empty after trimming, longer than
	// MaxPasskeyNameLen, not UTF-8 or with control or format characters.
	ErrInvalidPasskeyName = errors.New("authn: invalid passkey name")
)

// Passkey is what the UI shows of a stored passkey. It names the passkey by
// its row ID, never by its credential ID: the UI has no use for it, and
// credential IDs are best kept private (go-webauthn looks a passkey's
// owner up by credential ID before it checks the signature).
type Passkey struct {
	ID        int64
	Name      string
	CreatedAt time.Time
}

// ListPasskeys returns the user's passkeys, oldest first (PRD §5.7: admins
// list a user's passkeys; My passkeys lists one's own). It only reads.
func ListPasskeys(ctx context.Context, tx *sql.Tx, sub string) ([]Passkey, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT id, name, created_at FROM passkeys WHERE user_sub = ? ORDER BY id`, sub)
	if err != nil {
		return nil, fmt.Errorf("authn: list passkeys: %w", err)
	}
	defer rows.Close()
	keys := []Passkey{}
	for rows.Next() {
		var p Passkey
		var created int64
		if err := rows.Scan(&p.ID, &p.Name, &created); err != nil {
			return nil, fmt.Errorf("authn: list passkeys: %w", err)
		}
		p.CreatedAt = time.Unix(created, 0)
		keys = append(keys, p)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("authn: list passkeys: %w", err)
	}
	return keys, nil
}

// RemovePasskey deletes the user's passkey with row ID id and audits
// passkey.removed (PRD §5.2, §5.8). It returns rbac.ErrNotFound unless that
// passkey belongs to sub.
//
// In the same transaction it ends every session of sub except keep, the
// session ID the request making the change presented, audited as
// session.ended reason=passkey_removed (PRD §5.2, §5.3): a lost device that
// is still signed in loses access. keep is the user's own session when they
// (or an admin who is that user) remove their passkey; for an admin
// removing another user's passkey it is not sub's, so all of sub's
// sessions end. A refused removal ends nothing. A non-empty keep must
// still be a session of by.ID (session.ErrNoSession otherwise): the
// session that passed the request's guard may have ended since, e.g. a
// lost device signed out by a removal a moment earlier.
//
// It refuses an active user's last passkey (ErrLastPasskey): an active
// user without a passkey is not a state of the §5.1 lifecycle, and the way
// to replace a lost device's only passkey is a re-enroll link (§5.2). That
// also keeps the last admin able to sign in (§5.1). A disabled user's last
// passkey may go: re-enabling such a user makes them invited (§5.1).
// Self-service removal goes through RemoveOwnPasskey, which refuses every
// last passkey.
func RemovePasskey(ctx context.Context, tx *audit.Tx, by audit.Actor, sub string, id int64, keep string) error {
	if keep != "" {
		if err := session.Held(ctx, tx.Tx, by.ID, keep); err != nil {
			return err
		}
	}
	var owned bool
	var count int
	var status sql.NullString
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM passkeys WHERE id = ?1 AND user_sub = ?2),
		       (SELECT count(*) FROM passkeys WHERE user_sub = ?2),
		       (SELECT status FROM users WHERE sub = ?2)`, id, sub).Scan(&owned, &count, &status); err != nil {
		return fmt.Errorf("authn: remove passkey: %w", err)
	}
	if !owned {
		return rbac.ErrNotFound
	}
	if count <= 1 && status.String == rbac.StatusActive {
		return ErrLastPasskey
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM passkeys WHERE id = ? AND user_sub = ?`, id, sub); err != nil {
		return fmt.Errorf("authn: remove passkey: %w", err)
	}
	if err := tx.Record(ctx, by, "passkey.removed", sub, fmt.Sprintf("passkey=%d", id)); err != nil {
		return err
	}
	_, err := session.EndOthers(ctx, tx, by, sub, keep, "passkey_removed")
	return err
}

// Registrant returns active user sub with every stored passkey, to start
// a registration ceremony that adds one: the stored passkeys go out as
// excludeCredentials (PRD §5.2), so an authenticator that already holds
// one refuses to make another.
//
// Errors: rbac.ErrNotFound, ErrUserNotActive.
func Registrant(ctx context.Context, tx *sql.Tx, sub string) (*User, error) {
	u := &User{Sub: sub}
	var status string
	err := tx.QueryRowContext(ctx, `SELECT username, status FROM users WHERE sub = ?`, sub).Scan(&u.Username, &status)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, rbac.ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("authn: registrant: %w", err)
	}
	if status != rbac.StatusActive {
		return nil, ErrUserNotActive
	}
	if u.Credentials, err = credentials(ctx, tx, sub); err != nil {
		return nil, fmt.Errorf("authn: registrant: %w", err)
	}
	return u, nil
}

// AddPasskey stores cred, verified by a registration ceremony started for
// by.ID, as another passkey of that user and audits passkey.added (PRD
// §5.2, §5.8). It is named name, which the page sends in its own language
// (LANG §5.9) and which must pass the rename rules; the user can rename it.
//
// Errors: ErrInvalidPasskeyName, rbac.ErrNotFound, ErrUserNotActive,
// ErrTooManyPasskeys (PRD §5.1: at most MaxPasskeys), ErrPasskeyRegistered.
func AddPasskey(ctx context.Context, tx *audit.Tx, by audit.Actor, now time.Time, cred *webauthn.Credential, name string) (Passkey, error) {
	name, ok := passkeyName(name)
	if !ok {
		return Passkey{}, ErrInvalidPasskeyName
	}
	sub := by.ID
	var status string
	var count int
	err := tx.QueryRowContext(ctx, `
		SELECT status, (SELECT count(*) FROM passkeys WHERE user_sub = ?1) FROM users WHERE sub = ?1`,
		sub).Scan(&status, &count)
	if errors.Is(err, sql.ErrNoRows) {
		return Passkey{}, rbac.ErrNotFound
	}
	if err != nil {
		return Passkey{}, fmt.Errorf("authn: add passkey: %w", err)
	}
	if status != rbac.StatusActive {
		return Passkey{}, ErrUserNotActive
	}
	if count >= MaxPasskeys {
		return Passkey{}, ErrTooManyPasskeys
	}
	id, err := storePasskey(ctx, tx, now, sub, cred, name)
	if err != nil {
		return Passkey{}, err
	}
	if err := tx.Record(ctx, by, "passkey.added", sub, fmt.Sprintf("passkey=%d", id)); err != nil {
		return Passkey{}, err
	}
	return Passkey{ID: id, Name: name, CreatedAt: time.Unix(now.Unix(), 0)}, nil
}

// RenamePasskey sets the name of sub's passkey id, trimmed of surrounding
// space, and audits passkey.renamed (PRD §5.2, §5.8). The name isn't in the
// audit details: it is free text the user chose.
//
// Errors: ErrInvalidPasskeyName, rbac.ErrNotFound unless the passkey is
// sub's.
func RenamePasskey(ctx context.Context, tx *audit.Tx, by audit.Actor, sub string, id int64, name string) error {
	name, ok := passkeyName(name)
	if !ok {
		return ErrInvalidPasskeyName
	}
	res, err := tx.ExecContext(ctx, `UPDATE passkeys SET name = ? WHERE id = ? AND user_sub = ?`, name, id, sub)
	if err != nil {
		return fmt.Errorf("authn: rename passkey: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("authn: rename passkey: %w", err)
	} else if n == 0 {
		return rbac.ErrNotFound
	}
	return tx.Record(ctx, by, "passkey.renamed", sub, fmt.Sprintf("passkey=%d", id))
}

// RemoveOwnPasskey is My passkeys' remove: by.ID removes their own passkey
// id, but never their last one (PRD §5.2: the last remaining passkey
// cannot be removed). Audited as passkey.removed; ends by.ID's sessions
// except keep, the one making the request (see RemovePasskey).
//
// Errors: rbac.ErrNotFound unless the passkey is by.ID's, ErrLastPasskey.
func RemoveOwnPasskey(ctx context.Context, tx *audit.Tx, by audit.Actor, id int64, keep string) error {
	var owned bool
	var count int
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM passkeys WHERE id = ?1 AND user_sub = ?2),
		       (SELECT count(*) FROM passkeys WHERE user_sub = ?2)`, id, by.ID).Scan(&owned, &count); err != nil {
		return fmt.Errorf("authn: remove own passkey: %w", err)
	}
	if !owned {
		return rbac.ErrNotFound
	}
	if count <= 1 {
		return ErrLastPasskey
	}
	return RemovePasskey(ctx, tx, by, by.ID, id, keep)
}

// ValidPasskeyName reports whether name is a valid passkey name (see
// passkeyName). The finish handlers check it before they finish the
// ceremony, so a bad name uses up nothing (LANG §5.9).
func ValidPasskeyName(name string) bool {
	_, ok := passkeyName(name)
	return ok
}

// passkeyName returns name without surrounding white space, and whether
// that is a valid passkey name: 1 to MaxPasskeyNameLen characters of
// UTF-8 without control or format characters.
func passkeyName(name string) (string, bool) {
	name = strings.TrimSpace(name)
	if name == "" || !utf8.ValidString(name) || utf8.RuneCountInString(name) > MaxPasskeyNameLen {
		return "", false
	}
	// Control and format characters (zero-width, bidi overrides) could
	// make a name look blank or read differently in an admin's list.
	if strings.ContainsFunc(name, func(r rune) bool { return unicode.IsControl(r) || unicode.Is(unicode.Cf, r) }) {
		return "", false
	}
	return name, true
}
