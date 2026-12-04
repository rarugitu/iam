package authn

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/store"
)

// PRD §5.2: the last passkey can't be removed, also when a user's last
// two go at once. The count check and the delete are one write
// transaction that takes the write lock at BEGIN (BEGIN IMMEDIATE), so a
// second removal, here from a second store on the same file, waits for
// the first to commit and then sees one passkey left. Without IMMEDIATE,
// the second would read two passkeys from its snapshot and fail on the
// lock upgrade instead of waiting.
func TestRemoveLastTwoPasskeysConcurrent(t *testing.T) {
	for _, tc := range []struct {
		name   string
		remove func(ctx context.Context, tx *audit.Tx, sub string, id int64) error
	}{
		{"admin", func(ctx context.Context, tx *audit.Tx, sub string, id int64) error {
			return RemovePasskey(ctx, tx, admin, sub, id, "")
		}},
		{"self", func(ctx context.Context, tx *audit.Tx, sub string, id int64) error {
			return RemoveOwnPasskey(ctx, tx, audit.Actor{ID: sub, ClientIP: "10.0.0.2:443"}, id, "")
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			alice := e.user("alice", rbac.StatusActive)
			first, second := e.passkey(alice, 1), e.passkey(alice, 2)
			s2, err := store.Open(t.Context(), e.path)
			if err != nil {
				t.Fatal(err)
			}
			defer s2.Close()

			var secondErr error
			done := make(chan struct{})
			started := false
			firstErr := e.write(func(ctx context.Context, tx *audit.Tx) error {
				if err := tc.remove(ctx, tx, alice, first); err != nil {
					return err
				}
				// The first removal is done but not committed.
				started = true
				go func() {
					defer close(done)
					secondErr = e.log.Write(ctx, s2, func(tx *audit.Tx) error {
						return tc.remove(ctx, tx, alice, second)
					})
				}()
				select {
				case <-done:
					return fmt.Errorf("the second removal finished while the first was still open: %v", secondErr)
				case <-time.After(200 * time.Millisecond):
					return nil
				}
			})
			if started {
				<-done
			}
			if firstErr != nil {
				t.Fatalf("first removal: %v", firstErr)
			}
			if !errors.Is(secondErr, ErrLastPasskey) {
				t.Fatalf("second removal: %v, want ErrLastPasskey", secondErr)
			}
			if all, kept := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, alice),
				e.count(`SELECT count(*) FROM passkeys WHERE id = ?`, second); all != 1 || kept != 1 {
				t.Errorf("%d passkeys left, second one: %d; want exactly the second", all, kept)
			}
			if n := e.count(`SELECT count(*) FROM audit_log WHERE action = 'passkey.removed'`); n != 1 {
				t.Errorf("%d passkey.removed entries, want 1", n)
			}
			e.verify()
		})
	}
}
