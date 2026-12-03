package authn

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/rbac"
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
// It may remove the user's last passkey: an admin does that for a lost or
// compromised device (PRD §5.2), and the user then needs a re-enroll link.
// The one exception is the last admin's last passkey (rbac.ErrLastAdmin):
// without it nobody could sign in to administer iam (PRD §5.1).
// Self-service removal (My passkeys, M3.01) must refuse every last passkey
// itself.
func RemovePasskey(ctx context.Context, tx *audit.Tx, by audit.Actor, sub string, id int64) error {
	var owned bool
	var count int
	if err := tx.QueryRowContext(ctx, `
		SELECT EXISTS (SELECT 1 FROM passkeys WHERE id = ?1 AND user_sub = ?2),
		       (SELECT count(*) FROM passkeys WHERE user_sub = ?2)`, id, sub).Scan(&owned, &count); err != nil {
		return fmt.Errorf("authn: remove passkey: %w", err)
	}
	if !owned {
		return rbac.ErrNotFound
	}
	if count == 1 {
		if err := rbac.CheckNotLastAdmin(ctx, tx, sub); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx,
		`DELETE FROM passkeys WHERE id = ? AND user_sub = ?`, id, sub); err != nil {
		return fmt.Errorf("authn: remove passkey: %w", err)
	}
	return tx.Record(ctx, by, "passkey.removed", sub, fmt.Sprintf("passkey=%d", id))
}
