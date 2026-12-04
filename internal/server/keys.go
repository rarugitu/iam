package server

import (
	"context"
	"database/sql"
	"log/slog"
	"sync"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/keys"
	"github.com/rarugitu/iam/internal/store"
)

// startKeys runs at startup (PRD §5.5): it fails with keys.ErrUndecryptable,
// which names `iam keys rotate --emergency`, when the master key can't open
// the stored keys, and otherwise runs the first Maintain (on first run,
// creating the key that signs).
func startKeys(ctx context.Context, k *keys.Keys, log *audit.Log, s *store.Store) error {
	if err := checkKeys(ctx, k, s); err != nil {
		return err
	}
	return log.Write(ctx, s, func(tx *audit.Tx) error { return k.Maintain(ctx, tx, time.Now()) })
}

// checkKeys fails with keys.ErrUndecryptable when the master key can't
// open the stored keys (PRD §5.5).
func checkKeys(ctx context.Context, k *keys.Keys, s *store.Store) error {
	return s.Read(ctx, func(tx *sql.Tx) error { return k.Check(ctx, tx) })
}

// maintainKeys runs Maintain every interval until stop (automatic 90-day
// rotation and deletion of retired keys, PRD §5.5). A failure is logged and
// retried at the next tick; /readyz reports a missing active key. stop
// waits for a Maintain in progress, so the store can be closed after it.
func maintainKeys(ctx context.Context, k *keys.Keys, log *audit.Log, s *store.Store, every time.Duration, now func() time.Time, logger *slog.Logger) (stop func()) {
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-t.C:
			}
			err := log.Write(ctx, s, func(tx *audit.Tx) error { return k.Maintain(ctx, tx, now()) })
			if err != nil {
				logger.Error("signing key maintenance failed", "err", err)
			}
		}
	})
	var once sync.Once
	return func() {
		once.Do(func() { close(done) })
		wg.Wait()
	}
}

// readyCheck is the /readyz check (PRD §8): the database is writable and
// an active signing key opens with this master key.
func readyCheck(s *store.Store, k *keys.Keys, now func() time.Time) func(context.Context) error {
	return func(ctx context.Context) error {
		if err := s.CheckWritable(ctx); err != nil {
			return err
		}
		return s.Read(ctx, func(tx *sql.Tx) error {
			_, err := k.Active(ctx, tx, now())
			return err
		})
	}
}
