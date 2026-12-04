package server

import (
	"context"
	"log/slog"
	"net/http"
	"sync"
	"time"
)

// readyInterval is how long a readiness result is reused. /readyz is
// reachable from the internet (TLS passthrough routes the whole host) and
// there is no rate limiting (PRD §6), while each check is a durable write
// under the single write lock; so at most one check runs per interval,
// whatever the request rate. Kubernetes probes every 10 s by default, so
// every probe still sees a fresh result.
const readyInterval = 5 * time.Second

// readiness serves /readyz (PRD §8) from a cached check result. check runs
// at most once per readyInterval; callers that arrive while it runs wait
// for it and share its result. check is Store.CheckWritable; M2.03 adds
// the active signing key to it.
type readiness struct {
	check  func(context.Context) error
	now    func() time.Time
	logger *slog.Logger

	mu      sync.Mutex // held while check runs
	checked time.Time  // when the last check finished; zero before the first
	err     error      // its result
}

func newReadiness(check func(context.Context) error, now func() time.Time, logger *slog.Logger) *readiness {
	return &readiness{check: check, now: now, logger: logger}
}

// status returns the cached result, running check first when the cache is
// empty or older than readyInterval. The check is detached from ctx: one
// caller hanging up must not fail it for the others waiting on it.
func (rd *readiness) status(ctx context.Context) error {
	rd.mu.Lock()
	defer rd.mu.Unlock()
	if !rd.checked.IsZero() && rd.now().Sub(rd.checked) < readyInterval {
		return rd.err
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), readyTimeout)
	defer cancel()
	rd.err = rd.check(cctx)
	rd.checked = rd.now()
	if rd.err != nil {
		rd.logger.Warn("not ready", "err", rd.err)
	}
	return rd.err
}

func (rd *readiness) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	if err := rd.status(r.Context()); err != nil {
		w.WriteHeader(http.StatusServiceUnavailable)
		w.Write([]byte("database not writable\n"))
		return
	}
	w.Write([]byte("ok\n"))
}
