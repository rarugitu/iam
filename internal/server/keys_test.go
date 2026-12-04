package server

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/keys"
	"github.com/rarugitu/iam/internal/store"
)

func testKeys(t *testing.T, master byte) (*keys.Keys, *audit.Log) {
	t.Helper()
	mk := bytes.Repeat([]byte{master}, 32)
	k, err := keys.New(mk)
	if err != nil {
		t.Fatal(err)
	}
	log, err := audit.New(mk, testLogger(t), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return k, log
}

func keyCount(t *testing.T, s *store.Store) (n int) {
	t.Helper()
	if err := s.Read(t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(t.Context(), `SELECT count(*) FROM signing_keys`).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

func auditCount(t *testing.T, s *store.Store) (n int) {
	t.Helper()
	if err := s.Read(t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_log`).Scan(&n)
	}); err != nil {
		t.Fatal(err)
	}
	return n
}

// /readyz needs an active signing key that opens with this master key
// (PRD §8), on top of a writable database.
func TestReadyzNeedsActiveKey(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	k, log := testKeys(t, 1)
	clock := &fakeClock{t: time.Now()}
	h := newReadiness(readyCheck(s, k, clock.now), clock.now, testLogger(t))
	if w := do(h, "GET", "/readyz", nil); w.Code != 503 || w.Body.String() != "not ready\n" {
		t.Fatalf("no key: /readyz = %d %q, want 503", w.Code, w.Body)
	}
	if err := log.Write(t.Context(), s, func(tx *audit.Tx) error { return k.Maintain(t.Context(), tx, clock.now()) }); err != nil {
		t.Fatal(err)
	}
	clock.advance(readyInterval)
	if w := do(h, "GET", "/readyz", nil); w.Code != 200 {
		t.Fatalf("active key: /readyz = %d %q, want 200", w.Code, w.Body)
	}

	// Another master key can't open it: not ready.
	other, _ := testKeys(t, 2)
	h = newReadiness(readyCheck(s, other, clock.now), clock.now, testLogger(t))
	if w := do(h, "GET", "/readyz", nil); w.Code != 503 {
		t.Fatalf("undecryptable key: /readyz = %d, want 503", w.Code)
	}
	// Only a key that signs in the future (clock went back): not ready.
	past := func() time.Time { return clock.now().Add(-time.Hour) }
	h = newReadiness(readyCheck(s, k, past), past, testLogger(t))
	if w := do(h, "GET", "/readyz", nil); w.Code != 503 {
		t.Fatalf("no key active yet: /readyz = %d, want 503", w.Code)
	}
}

// startKeys creates the first key, and refuses to start, naming
// --emergency and writing nothing, when the master key can't open the
// stored keys (PRD §5.5).
func TestStartKeys(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	k, log := testKeys(t, 1)
	if err := startKeys(t.Context(), k, log, s); err != nil {
		t.Fatalf("first run: %v", err)
	}
	if n := keyCount(t, s); n != 1 {
		t.Fatalf("first run: %d keys, want 1", n)
	}
	if err := startKeys(t.Context(), k, log, s); err != nil || keyCount(t, s) != 1 {
		t.Fatalf("second start: %v, %d keys; want nil, 1", err, keyCount(t, s))
	}

	other, otherLog := testKeys(t, 2)
	entries := auditCount(t, s)
	err := startKeys(t.Context(), other, otherLog, s)
	if !errors.Is(err, keys.ErrUndecryptable) || !strings.Contains(err.Error(), "iam keys rotate --emergency") {
		t.Fatalf("wrong master key: %v, want ErrUndecryptable naming --emergency", err)
	}
	if keyCount(t, s) != 1 || auditCount(t, s) != entries {
		t.Fatal("refused start wrote to the database")
	}
}

// maintainKeys rotates on its ticker; stop ends it and is safe to call
// repeatedly and concurrently.
func TestMaintainKeysLoop(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	k, log := testKeys(t, 1)
	t0 := time.Now()
	if err := log.Write(t.Context(), s, func(tx *audit.Tx) error { return k.Maintain(t.Context(), tx, t0) }); err != nil {
		t.Fatal(err)
	}
	due := func() time.Time { return t0.Add(keys.RotationPeriod - keys.PublishLead) }
	stop := maintainKeys(t.Context(), k, log, s, 5*time.Millisecond, due, testLogger(t))
	deadline := time.Now().Add(5 * time.Second)
	for keyCount(t, s) != 2 {
		if time.Now().After(deadline) {
			t.Fatal("no scheduled rotation within 5 s")
		}
		time.Sleep(5 * time.Millisecond)
	}
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(stop) // concurrent and repeated stops are safe
	}
	wg.Wait()
	if n := keyCount(t, s); n != 2 {
		t.Fatalf("%d keys, want 2", n)
	}
}

// A start refused because the master key can't open the stored keys
// writes no witness line: otherwise each crash-loop restart under a
// replaced key would log the chain head with the new key's
// master_key_fingerprint, and the lost-key runbook's fingerprint check
// would read "not replaced" (PRD §5.5, §5.8). The same start under the
// right key does log the head.
func TestRunRefusedStartWitnessesNothing(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writeCert(t, certFile, keyFile)
	s := openStore(t, filepath.Join(dir, "iam.db"))
	if err := startKeys(t.Context(), mustKeys(t, 1), mustLog(t, 1, testLogger(t)), s); err != nil {
		t.Fatal(err)
	}
	cfg := func(master byte, out *syncBuffer) Config {
		return Config{
			Listen: "127.0.0.1:0", TLSCert: certFile, TLSKey: keyFile,
			Issuer: "https://localhost", Store: s,
			Audit: mustLog(t, master, slog.New(slog.NewJSONHandler(out, nil))),
			Keys:  mustKeys(t, master), Logger: testLogger(t),
		}
	}

	var refused syncBuffer
	if err := Run(t.Context(), cfg(2, &refused)); !errors.Is(err, keys.ErrUndecryptable) {
		t.Fatalf("other master key: Run = %v, want ErrUndecryptable", err)
	}
	if strings.Contains(refused.String(), `"msg":"audit"`) {
		t.Fatalf("refused start wrote a witness line:\n%s", refused.String())
	}

	var started syncBuffer
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg(1, &started)) }()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(started.String(), `"msg":"audit"`) {
		if time.Now().After(deadline) {
			cancel()
			t.Fatalf("right master key: no witness line for the head within 5 s (Run: %v)", <-done)
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("right master key: Run = %v", err)
	}
}

func mustKeys(t *testing.T, master byte) *keys.Keys {
	t.Helper()
	k, err := keys.New(bytes.Repeat([]byte{master}, 32))
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func mustLog(t *testing.T, master byte, logger *slog.Logger) *audit.Log {
	t.Helper()
	log, err := audit.New(bytes.Repeat([]byte{master}, 32), logger, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return log
}
