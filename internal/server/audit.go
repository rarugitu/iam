package server

import (
	"context"
	"errors"
	"log/slog"
	"runtime/debug"
	"sync"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/store"
)

// pruneAudit runs audit.Prune at once and then every interval until stop
// (PRD §5.8: 1-year retention, and the full verification that bounds how
// long a change to already-verified entries goes unseen). It runs in the
// background: a full verification of a year of entries takes longer than
// startup may. A broken chain or a failure is logged and retried at the
// next tick. stop waits for a run in progress, so the store can be closed
// after it.
func pruneAudit(ctx context.Context, log *audit.Log, s *store.Store, every time.Duration, logger *slog.Logger) (stop func()) {
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			n, err := log.Prune(ctx, s)
			switch {
			case errors.Is(err, audit.ErrChainBroken):
				logger.Error("audit chain verification failed, pruning skipped", "err", err)
			case err != nil && ctx.Err() == nil:
				logger.Error("audit pruning failed", "err", err)
			case n > 0:
				logger.Info("audit entries pruned", "count", n)
			}
			// Hand the garbage of reading every entry back to the OS now
			// rather than leaving it to the background scavenger: an idle
			// server sits on it otherwise (PRD §9 idle RAM).
			debug.FreeOSMemory()
			select {
			case <-done:
				return
			case <-ctx.Done():
				return
			case <-t.C:
			}
		}
	})
	var once sync.Once
	return func() {
		once.Do(func() { close(done) })
		wg.Wait()
	}
}
