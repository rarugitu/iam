package server

import (
	"bytes"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rarugitu/iam/internal/audit"
)

// syncBuffer is a logger sink the prune goroutine and the test share.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}

// pruneAudit prunes at startup, without waiting for its first tick
// (PRD §5.8), and logs what it did; stop waits for it and is safe to
// call repeatedly.
func TestPruneAuditAtStart(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	mk := bytes.Repeat([]byte{1}, 32)
	var now time.Time = time.Unix(1_800_000_000, 0)
	var mu sync.Mutex
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	log, err := audit.New(mk, testLogger(t), clock)
	if err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if err := log.Write(t.Context(), s, func(tx *audit.Tx) error {
			return tx.Record(t.Context(), audit.Actor{ID: audit.ActorCLI}, "user.created", "", "")
		}); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	now = now.Add(2 * audit.Retention)
	mu.Unlock()
	out := &syncBuffer{}
	stop := pruneAudit(t.Context(), log, s, time.Hour, slog.New(slog.NewJSONHandler(out, nil)))
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(out.String(), `"msg":"audit entries pruned","count":2`) {
		if time.Now().After(deadline) {
			t.Fatalf("no prune at start within 5 s; log: %s", out)
		}
		time.Sleep(5 * time.Millisecond)
	}
	stop()
	stop()
	if n := auditCount(t, s); n != 2 { // the kept head and the anchor
		t.Errorf("%d entries after pruning, want 2", n)
	}
}

// A broken chain is logged as an error and nothing is pruned.
func TestPruneAuditBrokenChain(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	_, log := testKeys(t, 1)
	_, other := testKeys(t, 2) // another master key: nothing verifies
	for range 3 {
		if err := other.Write(t.Context(), s, func(tx *audit.Tx) error {
			return tx.Record(t.Context(), audit.Actor{ID: audit.ActorCLI}, "user.created", "", "")
		}); err != nil {
			t.Fatal(err)
		}
	}
	out := &syncBuffer{}
	stop := pruneAudit(t.Context(), log, s, time.Hour, slog.New(slog.NewJSONHandler(out, nil)))
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(out.String(), `"level":"ERROR","msg":"audit chain verification failed, pruning skipped"`) {
		if time.Now().After(deadline) {
			t.Fatalf("no error logged within 5 s; log: %s", out)
		}
		time.Sleep(5 * time.Millisecond)
	}
	stop()
	if n := auditCount(t, s); n != 3 {
		t.Errorf("%d entries, want 3", n)
	}
}
