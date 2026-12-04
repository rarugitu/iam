package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/rarugitu/iam/internal/store"
)

// dataVersion reads PRAGMA data_version on obs's single connection: it
// changes whenever another connection commits a write to the file.
func dataVersion(t *testing.T, obs *store.Store) int64 {
	t.Helper()
	var v int64
	err := obs.Read(t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(t.Context(), "PRAGMA data_version").Scan(&v)
	})
	if err != nil {
		t.Fatal(err)
	}
	return v
}

// burst sends n concurrent GET /readyz to h, released together, and
// returns the status codes seen.
func burst(h http.Handler, n int) map[int]int {
	var (
		start = make(chan struct{})
		wg    sync.WaitGroup
		mu    sync.Mutex
		codes = map[int]int{}
	)
	for range n {
		wg.Go(func() {
			<-start
			w := httptest.NewRecorder()
			h.ServeHTTP(w, httptest.NewRequest("GET", "/readyz", nil))
			mu.Lock()
			codes[w.Code]++
			mu.Unlock()
		})
	}
	close(start)
	wg.Wait()
	return codes
}

type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) advance(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// 100 concurrent /readyz calls run the writability check once, and later
// calls within readyInterval run it not at all (PRD §6, §8). The write is
// counted both at the check and in the file, through another connection.
func TestReadyzChecksOncePerInterval(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iam.db")
	s, obs := openStore(t, path), openStore(t, path)
	var checks atomic.Int32
	check := func(ctx context.Context) error {
		checks.Add(1)
		time.Sleep(20 * time.Millisecond) // let the burst pile up behind it
		return s.CheckWritable(ctx)
	}
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	h := newReadiness(check, clock.now, testLogger(t))

	v0 := dataVersion(t, obs)
	if codes := burst(h, 100); codes[200] != 100 {
		t.Fatalf("first burst: status codes %v, want 100 × 200", codes)
	}
	v1 := dataVersion(t, obs)
	if n := checks.Load(); n != 1 {
		t.Fatalf("first burst ran %d checks, want 1", n)
	}
	if v1 == v0 {
		t.Fatal("first burst: no write reached the file; the check proves nothing")
	}

	clock.advance(readyInterval - time.Second)
	if codes := burst(h, 100); codes[200] != 100 {
		t.Fatalf("second burst: status codes %v, want 100 × 200", codes)
	}
	if n := checks.Load(); n != 1 {
		t.Fatalf("second burst within the interval ran %d more checks, want 0", n-1)
	}
	if v2 := dataVersion(t, obs); v2 != v1 {
		t.Fatal("second burst within the interval wrote to the file")
	}

	clock.advance(time.Second)
	if codes := burst(h, 100); codes[200] != 100 {
		t.Fatalf("third burst: status codes %v, want 100 × 200", codes)
	}
	if n := checks.Load(); n != 2 {
		t.Fatalf("after the interval: %d checks in total, want 2", n)
	}
	if v3 := dataVersion(t, obs); v3 == v1 {
		t.Fatal("after the interval: the check wrote nothing")
	}
}

// The wiring in routes uses the cache too: a second burst right after the
// first leaves the file untouched.
func TestReadyzRoutesCached(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iam.db")
	h, obs := testRoutes(t, openStore(t, path)), openStore(t, path)
	v0 := dataVersion(t, obs)
	if codes := burst(h, 100); codes[200] != 100 {
		t.Fatalf("first burst: status codes %v", codes)
	}
	v1 := dataVersion(t, obs)
	if v1 == v0 {
		t.Fatal("first burst: no write reached the file")
	}
	if codes := burst(h, 100); codes[200] != 100 {
		t.Fatalf("second burst: status codes %v", codes)
	}
	if v2 := dataVersion(t, obs); v2 != v1 {
		t.Fatal("second burst wrote to the file: /readyz is not cached")
	}
}

// A failure is cached and logged once per check, not per request, and the
// next check after the interval can recover.
func TestReadyzFailureCached(t *testing.T) {
	var buf bytes.Buffer
	var mu sync.Mutex
	logger := slog.New(slog.NewJSONHandler(&lockedWriter{w: &buf, mu: &mu}, nil))
	fail := true
	var checks int
	check := func(context.Context) error {
		checks++
		if fail {
			return errors.New("disk I/O error")
		}
		return nil
	}
	clock := &fakeClock{t: time.Unix(1_800_000_000, 0)}
	h := newReadiness(check, clock.now, logger)

	if codes := burst(h, 50); codes[503] != 50 {
		t.Fatalf("failing check: status codes %v, want 50 × 503", codes)
	}
	fail = false // the volume came back; the cache still says 503
	if w := do(h, "GET", "/readyz", nil); w.Code != 503 || w.Body.String() != "database not writable\n" {
		t.Fatalf("within the interval: %d %q, want the cached 503", w.Code, w.Body)
	}
	mu.Lock()
	logged := strings.Count(buf.String(), `"msg":"not ready"`)
	mu.Unlock()
	if checks != 1 || logged != 1 {
		t.Fatalf("checks = %d, not-ready log lines = %d; want 1 and 1", checks, logged)
	}

	clock.advance(readyInterval)
	if w := do(h, "GET", "/readyz", nil); w.Code != 200 {
		t.Fatalf("after recovery and the interval: %d %q, want 200", w.Code, w.Body)
	}
	if checks != 2 {
		t.Fatalf("checks = %d, want 2", checks)
	}
}

type lockedWriter struct {
	w  *bytes.Buffer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

// A caller that hangs up doesn't cancel the shared check: the callers
// waiting on it, and the cache, must not get its context error. The check
// is still bounded by readyTimeout.
func TestReadyzCheckDetachedFromCaller(t *testing.T) {
	var gotErr error
	var deadline time.Duration
	check := func(ctx context.Context) error {
		gotErr = ctx.Err()
		d, ok := ctx.Deadline()
		if !ok {
			return errors.New("check has no deadline")
		}
		deadline = time.Until(d)
		return nil
	}
	h := newReadiness(check, time.Now, testLogger(t))
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest("GET", "/readyz", nil).WithContext(ctx))
	if w.Code != 200 || gotErr != nil {
		t.Fatalf("hung-up caller: %d %q, check ctx error %v; want 200 and nil", w.Code, w.Body, gotErr)
	}
	if deadline <= 0 || deadline > readyTimeout {
		t.Fatalf("check deadline in %v, want within (0, %v]", deadline, readyTimeout)
	}
}
