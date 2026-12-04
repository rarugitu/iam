package audit

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/rarugitu/iam/internal/store"
)

// clock is a settable time source for Logs under test.
type clock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *clock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *clock) set(t time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = t
}

const day = 24 * time.Hour

func clockedLog(t *testing.T, c *clock, out *bytes.Buffer) *Log {
	t.Helper()
	if out == nil {
		out = new(bytes.Buffer)
	}
	l, err := New(masterKey, slog.New(slog.NewJSONHandler(out, nil)), c.now)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func prune(t *testing.T, l *Log, s *store.Store) int64 {
	t.Helper()
	n, err := l.Prune(t.Context(), s)
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	return n
}

func entryAt(t *testing.T, s *store.Store, seq int64) Entry {
	t.Helper()
	var e Entry
	if err := s.Read(t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(t.Context(), `SELECT `+entryColumns+` FROM audit_log WHERE seq = ?`, seq).
			Scan(&e.Seq, &e.Time, &e.Actor, &e.Action, &e.Target, &e.ClientIP, &e.Details, &e.PrevHash, &e.Hash)
	}); err != nil {
		t.Fatalf("entry %d: %v", seq, err)
	}
	return e
}

func seqRange(t *testing.T, s *store.Store) (lo, hi int64) {
	t.Helper()
	if err := s.Read(t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(t.Context(), `SELECT COALESCE(MIN(seq), 0), COALESCE(MAX(seq), 0) FROM audit_log`).Scan(&lo, &hi)
	}); err != nil {
		t.Fatal(err)
	}
	return lo, hi
}

func wantAnchor(t *testing.T, s *store.Store, seq int64, last Entry) {
	t.Helper()
	a := entryAt(t, s, seq)
	want := fmt.Sprintf("last_seq=%d last_hash=%x", last.Seq, last.Hash)
	if a.Action != ActionPruned || a.Actor != ActorSystem || a.Target != "" || a.ClientIP != "" || a.Details != want {
		t.Errorf("anchor %d = %+v, want details %q", seq, a, want)
	}
}

// PRD §5.8: entries older than a year are deleted, an audit.pruned entry
// records the last deleted entry's sequence number and hash, and
// verification starts from it.
func TestPrune(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	c := &clock{t: t0}
	l := clockedLog(t, c, nil)
	if n := prune(t, l, s); n != 0 {
		t.Fatalf("empty log: pruned %d", n)
	}
	old := seed(t, l, s, 5) // 1..5 at t0
	c.set(t0.Add(200 * day))
	seed(t, l, s, 3) // 6..8
	c.set(t0.Add(Retention - time.Second))
	if n := prune(t, l, s); n != 0 {
		t.Fatalf("a second before a year: pruned %d", n)
	}
	c.set(t0.Add(Retention + time.Second))
	if n := prune(t, l, s); n != 5 {
		t.Fatalf("pruned %d, want 5", n)
	}
	if lo, hi := seqRange(t, s); lo != 6 || hi != 9 {
		t.Fatalf("entries %d..%d, want 6..9", lo, hi)
	}
	wantAnchor(t, s, 9, old[4])
	for name, l := range map[string]*Log{"same process": l, "new process": clockedLog(t, c, nil)} {
		if st := check(t, l, s); st.First != 6 || st.Head != 9 || st.Broken != nil {
			t.Errorf("%s after pruning: %+v", name, st)
		}
	}
	if n := prune(t, l, s); n != 0 {
		t.Errorf("pruning again: %d", n)
	}
	if _, hi := seqRange(t, s); hi != 9 {
		t.Errorf("pruning nothing appended an anchor: head %d", hi)
	}
	// A year after 6..8, they go too; the first anchor (9) is younger.
	mid := entryAt(t, s, 8)
	c.set(t0.Add(200*day + Retention + time.Second))
	if n := prune(t, l, s); n != 3 {
		t.Fatalf("second prune: %d, want 3", n)
	}
	wantAnchor(t, s, 10, mid)
	if st := check(t, clockedLog(t, c, nil), s); st.First != 9 || st.Head != 10 || st.Broken != nil {
		t.Errorf("after the second prune: %+v", st)
	}
}

// An entry goes only when it and every entry before it are old enough, so
// a clock that went back keeps entries longer. The newest entry is kept
// whatever its age, so the chain always has a head to compare with the
// witness copy.
func TestPruneKeeps(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	c := &clock{t: t0.Add(10 * day)}
	l := clockedLog(t, c, nil)
	seed(t, l, s, 2) // 1, 2 at t0+10d
	c.set(t0)        // the clock went back
	seed(t, l, s, 3) // 3..5 at t0
	c.set(t0.Add(Retention + day))
	if n := prune(t, l, s); n != 0 {
		t.Fatalf("pruned %d entries behind a younger one", n)
	}
	c.set(t0.Add(10*day + 2*Retention))
	last := entryAt(t, s, 4)
	if n := prune(t, l, s); n != 4 {
		t.Fatalf("everything old: pruned %d, want 4", n)
	}
	if lo, hi := seqRange(t, s); lo != 5 || hi != 6 {
		t.Errorf("entries %d..%d, want 5..6", lo, hi)
	}
	wantAnchor(t, s, 6, last)
	if st := check(t, clockedLog(t, c, nil), s); st.First != 5 || st.Broken != nil {
		t.Errorf("after pruning: %+v", st)
	}
}

// A backlog is pruned pruneBatch entries per transaction, each with its
// own anchor.
func TestPruneBatches(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	c := &clock{t: t0}
	l := clockedLog(t, c, nil)
	n := 2*pruneBatch + 5
	if err := l.Write(t.Context(), s, func(tx *Tx) error {
		for i := range n {
			if _, err := tx.Append(t.Context(), Event{Actor: ActorSystem, Action: "test", Details: fmt.Sprint(i)}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	c.set(t0.Add(Retention + day))
	appendOne(t, l, s, Event{Actor: ActorSystem, Action: "young"}) // n+1
	last := []Entry{entryAt(t, s, pruneBatch), entryAt(t, s, 2*pruneBatch), entryAt(t, s, int64(n))}
	if got := prune(t, l, s); got != int64(n) {
		t.Fatalf("pruned %d, want %d", got, n)
	}
	lo, hi := seqRange(t, s)
	if lo != int64(n)+1 || hi != int64(n)+4 {
		t.Fatalf("entries %d..%d, want %d..%d", lo, hi, n+1, n+4)
	}
	for i, e := range last {
		wantAnchor(t, s, int64(n)+2+int64(i), e)
	}
	if st := check(t, clockedLog(t, c, nil), s); st.First != int64(n)+1 || st.Broken != nil {
		t.Errorf("after batches: %+v", st)
	}
}

// A chain that doesn't verify is not pruned: the evidence stays.
func TestPruneBrokenChain(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	c := &clock{t: t0}
	l := clockedLog(t, c, nil)
	seed(t, l, s, 4)
	if st := check(t, l, s); st.Broken != nil {
		t.Fatal(st.Broken)
	}
	// Changed after Check verified it: only the full verification sees it.
	sqlExec(t, s, `UPDATE audit_log SET details = 'x' WHERE seq = 2`)
	c.set(t0.Add(2 * Retention))
	n, err := l.Prune(t.Context(), s)
	ce, ok := errors.AsType[*ChainError](err)
	if !errors.Is(err, ErrChainBroken) || !ok || ce.Seq != 2 || n != 0 {
		t.Fatalf("Prune = %d, %v; want ErrChainBroken at entry 2", n, err)
	}
	if lo, hi := seqRange(t, s); lo != 1 || hi != 4 {
		t.Errorf("entries %d..%d after a refused prune", lo, hi)
	}
	// The failure dropped the checkpoint: the viewer shows it too.
	if st := check(t, l, s); st.Broken == nil || st.Broken.Seq != 2 {
		t.Errorf("Check after the refused prune: %+v", st.Broken)
	}
}

// rehash recomputes entry seq's hash after a change, as only someone
// with the master key (or a bug in iam) could.
func rehash(t *testing.T, l *Log, s *store.Store, seq int64) {
	t.Helper()
	e := entryAt(t, s, seq)
	sqlExec(t, s, `UPDATE audit_log SET hash = ? WHERE seq = ?`, l.mac(e), seq)
}

// Without the master key, nobody can move or forge the anchor to hide
// deleted entries, nor put entries back below it. Both the pruning
// process (whose checkpoint, entry 9, is past the anchor's range) and a
// new one see every change. When the change removes or rehashes the
// checkpoint entry itself, the pruning process says so (replaced).
func TestPruneAnchorTampering(t *testing.T) {
	const forged = "hash does not match the entry"
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, l *Log, s *store.Store)
		seq    int64
		reason string
		// replaced: the change removes or rehashes the checkpoint
		// entry, so the same process reports entry 9 as replaced.
		replaced bool
	}{
		{"malformed details", func(t *testing.T, _ *Log, s *store.Store) {
			sqlExec(t, s, `UPDATE audit_log SET details = 'last_seq=5' WHERE seq = 9`)
		}, 9, forged, false},
		{"last_seq moved up over deleted entries", func(t *testing.T, _ *Log, s *store.Store) {
			e := entryAt(t, s, 7)
			sqlExec(t, s, `DELETE FROM audit_log WHERE seq IN (6, 7)`)
			sqlExec(t, s, `UPDATE audit_log SET details = ? WHERE seq = 9`, fmt.Sprintf(anchorFormat, 7, e.Hash))
		}, 9, forged, false},
		{"verified entry rewritten into an anchor", func(t *testing.T, l *Log, s *store.Store) {
			seed(t, l, s, 2)                                             // 10, 11
			if st := check(t, l, s); st.Head != 11 || st.Broken != nil { // checkpoint: 11
				t.Fatalf("before: %+v", st)
			}
			// 10 now claims 6..8 were pruned, and they are gone: the
			// count matches and 10 is below the checkpoint.
			sqlExec(t, s, `UPDATE audit_log SET action = 'audit.pruned', details = ? WHERE seq = 10`,
				fmt.Sprintf(anchorFormat, 8, entryAt(t, s, 8).Hash))
			sqlExec(t, s, `DELETE FROM audit_log WHERE seq BETWEEN 6 AND 8`)
		}, 10, forged, false},
		{"forged newer anchor", func(t *testing.T, _ *Log, s *store.Store) {
			e := entryAt(t, s, 9)
			sqlExec(t, s, `DELETE FROM audit_log WHERE seq IN (6, 7)`)
			sqlExec(t, s, `INSERT INTO audit_log (seq, time, actor, action, target, client_ip, details, prev_hash, hash)
				VALUES (10, 0, 'system', 'audit.pruned', '', '', ?, ?, ?)`,
				fmt.Sprintf(anchorFormat, 7, entryAt(t, s, 8).PrevHash), e.Hash, make([]byte, 32))
		}, 10, forged, false},
		{"anchor and later entries deleted", func(t *testing.T, _ *Log, s *store.Store) {
			sqlExec(t, s, `DELETE FROM audit_log WHERE seq >= 9`)
		}, 1, "missing", true},
		{"entry put back below the anchor", func(t *testing.T, _ *Log, s *store.Store) {
			sqlExec(t, s, `INSERT INTO audit_log (seq, time, actor, action, target, client_ip, details, prev_hash, hash)
				VALUES (3, 0, 'cli', 'user.created', '', '', '', zeroblob(32), zeroblob(32))`)
		}, 3, "present although an earlier audit.pruned entry deleted it", false},
		// An anchor with a valid hash but bad details can only come from
		// the master key or a bug; it still doesn't verify.
		{"authentic but malformed", func(t *testing.T, l *Log, s *store.Store) {
			sqlExec(t, s, `UPDATE audit_log SET details = 'last_seq=5' WHERE seq = 9`)
			rehash(t, l, s, 9)
		}, 9, "malformed audit.pruned entry", false},
		{"authentic but non-canonical", func(t *testing.T, l *Log, s *store.Store) {
			sqlExec(t, s, `UPDATE audit_log SET details = details || ' ' WHERE seq = 9`)
			rehash(t, l, s, 9)
		}, 9, "malformed audit.pruned entry", false},
		{"authentic but at or after itself", func(t *testing.T, l *Log, s *store.Store) {
			sqlExec(t, s, `UPDATE audit_log SET details = ? WHERE seq = 9`, fmt.Sprintf(anchorFormat, 9, entryAt(t, s, 8).Hash))
			rehash(t, l, s, 9)
		}, 9, "malformed audit.pruned entry", false},
		{"authentic but other hash", func(t *testing.T, l *Log, s *store.Store) {
			sqlExec(t, s, `UPDATE audit_log SET details = ? WHERE seq = 9`, fmt.Sprintf(anchorFormat, 5, make([]byte, 32)))
			rehash(t, l, s, 9)
		}, 6, "prev_hash does not match the previous entry", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
			c := &clock{t: t0}
			l := clockedLog(t, c, nil)
			seed(t, l, s, 5)
			c.set(t0.Add(200 * day))
			seed(t, l, s, 3)
			c.set(t0.Add(Retention + day))
			if n := prune(t, l, s); n != 5 {
				t.Fatalf("pruned %d", n)
			}
			if st := check(t, l, s); st.Head != 9 || st.Broken != nil { // checkpoint: 9
				t.Fatalf("after pruning: %+v", st)
			}
			tc.change(t, l, s)
			same, sameReason := tc.seq, tc.reason
			if tc.replaced {
				same, sameReason = 9, errReplaced
			}
			if st := check(t, l, s); st.Broken == nil || st.Broken.Seq != same || st.Broken.Reason != sameReason {
				t.Errorf("same process: %+v, want entry %d %q", st.Broken, same, sameReason)
			}
			if st := check(t, clockedLog(t, c, nil), s); st.Broken == nil || st.Broken.Seq != tc.seq || st.Broken.Reason != tc.reason {
				t.Errorf("new process: %+v, want entry %d %q", st.Broken, tc.seq, tc.reason)
			}
			if _, err := l.Prune(t.Context(), s); !errors.Is(err, ErrChainBroken) {
				t.Errorf("Prune: %v, want ErrChainBroken", err)
			}
		})
	}
}

// Check and Prune wait for each other, but a request that gives up
// stops waiting.
func TestCheckWaitHonoursContext(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	l := newLog(t, masterKey, nil)
	if err := l.cp.lock(t.Context()); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := l.Check(ctx, s); !errors.Is(err, context.Canceled) {
		t.Errorf("Check while locked: %v, want context.Canceled", err)
	}
	if _, err := l.Prune(ctx, s); !errors.Is(err, context.Canceled) {
		t.Errorf("Prune while locked: %v, want context.Canceled", err)
	}
	l.cp.unlock()
	if st := check(t, l, s); st.Broken != nil {
		t.Error(st.Broken)
	}
}

// In `iam serve`, pruning never deletes the entry the witness last
// emitted, which catchUp checks is still there: on a quiet instance
// whose newest entry is a year old, a CLI entry arriving between two
// polls would otherwise make the old head prunable.
func TestPruneKeepsWitnessedEntry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iam.db")
	server, cli := openStore(t, path), openStore(t, path)
	c := &clock{t: t0}
	out := &lockedBuffer{}
	serverLog, err := New(masterKey, slog.New(slog.NewJSONHandler(out, nil)), c.now)
	if err != nil {
		t.Fatal(err)
	}
	seed(t, serverLog, server, 3) // 1..3 at t0, before the witness starts
	stop, err := serverLog.Witness(t.Context(), server, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	c.set(t0.Add(2 * Retention))
	appendOne(t, clockedLog(t, c, nil), cli, Event{Actor: ActorCLI, Action: "user.created"}) // 4, not yet witnessed
	if n := prune(t, serverLog, server); n == 0 || n > 3 {
		t.Fatalf("pruned %d", n)
	}
	stop()
	for _, r := range witness(t, out.snapshot()) {
		if r["msg"] != "audit" {
			t.Errorf("witness logged %v", r)
		}
	}
	if st := check(t, serverLog, server); st.Broken != nil {
		t.Errorf("after pruning: %+v", st.Broken)
	}
}

// Pruning deletes old entries, the checkpoint's among them, but Prune
// moves the checkpoint to the head first, so Check doesn't take the
// pruned checkpoint entry for a removed one.
func TestCheckAcrossPrune(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	c := &clock{t: t0}
	l := clockedLog(t, c, nil)
	seed(t, l, s, 5)
	if st := check(t, l, s); st.Head != 5 || st.Broken != nil { // checkpoint: 5
		t.Fatalf("before: %+v", st)
	}
	c.set(t0.Add(200 * day))
	seed(t, l, s, 3)
	c.set(t0.Add(Retention + day))
	if n := prune(t, l, s); n != 5 { // 1..5 deleted, anchor 9
		t.Fatalf("pruned %d", n)
	}
	seed(t, l, s, 2)
	for i := range 2 {
		if st := check(t, l, s); st.First != 6 || st.Head != 11 || st.Broken != nil {
			t.Errorf("check %d after pruning: %+v", i, st)
		}
	}
}

// PRD §5.8, §7: the server prunes while the CLI, a second process with
// its own store and Log, appends. The appends race both Prune's full
// verification and its write transactions: entries appended after the
// verification read the head must still be linked to by the anchors.
// Every append lands, the chain doesn't fork, and it verifies from the
// last anchor in a new process and in the pruning one. (An append landing
// between two prune batches can't be forced without a hook: the server
// begins the next batch at once.)
func TestPruneWhileCLIAppends(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iam.db")
	server, cli := openStore(t, path), openStore(t, path)
	c := &clock{t: t0}
	l := clockedLog(t, c, nil)
	cliLog := clockedLog(t, c, nil)
	old := pruneBatch + 5 // two prune transactions
	if err := l.Write(t.Context(), server, func(tx *Tx) error {
		for i := range old {
			if _, err := tx.Append(t.Context(), Event{Actor: ActorSystem, Action: "test", Details: fmt.Sprint(i)}); err != nil {
				return err
			}
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	c.set(t0.Add(Retention + day))

	// The CLI appends until Prune is done, pausing between appends as a
	// person would (without a pause, SQLite's unfair busy waiting lets it
	// starve Prune for seconds). during counts the appends that landed
	// while Prune ran; beforePrune is the last CLI entry before it began.
	var mu sync.Mutex
	var appended, during int
	var beforePrune int64
	phase := 0 // 0 before Prune, 1 while it runs, 2 after
	stop, started, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			var e Entry
			if err := cliLog.Write(t.Context(), cli, func(tx *Tx) error {
				var err error
				e, err = tx.Append(t.Context(), Event{Actor: ActorCLI, Action: "cli.test", Details: fmt.Sprint(i)})
				return err
			}); err != nil {
				done <- err
				return
			}
			mu.Lock()
			appended++
			switch phase {
			case 0:
				beforePrune = e.Seq
			case 1:
				during++
			}
			mu.Unlock()
			if i == 0 {
				close(started)
			}
			time.Sleep(time.Millisecond)
		}
	}()
	select {
	case <-started:
	case err := <-done:
		t.Fatalf("CLI append: %v", err)
	}
	mu.Lock()
	phase = 1
	mu.Unlock()
	n, err := l.Prune(t.Context(), server)
	mu.Lock()
	phase = 2
	mu.Unlock()
	close(stop)
	if err := <-done; err != nil {
		t.Fatalf("CLI append: %v", err)
	}
	if err != nil {
		t.Fatalf("Prune: %v", err)
	}
	if during == 0 {
		t.Fatal("no CLI append landed while Prune ran; the test proves nothing")
	}
	if n != int64(old) {
		t.Errorf("pruned %d, want %d", n, old)
	}

	var cliRows, anchors int
	var firstAnchor int64
	if err := server.Read(t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(t.Context(), `SELECT
			(SELECT count(*) FROM audit_log WHERE action = 'cli.test'),
			(SELECT count(*) FROM audit_log WHERE action = ?1),
			(SELECT COALESCE(MIN(seq), 0) FROM audit_log WHERE action = ?1)`, ActionPruned).Scan(&cliRows, &anchors, &firstAnchor)
	}); err != nil {
		t.Fatal(err)
	}
	if cliRows != appended || anchors != 2 {
		t.Fatalf("%d CLI entries and %d anchors, want %d and 2", cliRows, anchors, appended)
	}
	// The first anchor follows a CLI entry made while Prune ran, so the
	// prune write raced the CLI, not just the verification before it.
	if e := entryAt(t, server, firstAnchor-1); e.Action != "cli.test" || e.Seq <= beforePrune {
		t.Errorf("entry %d before the first anchor: %s, want a CLI entry after %d", e.Seq, e.Action, beforePrune)
	}
	lo, hi := seqRange(t, server)
	if lo != int64(old)+1 || hi != int64(old+appended+anchors) {
		t.Errorf("entries %d..%d, want %d..%d", lo, hi, old+1, old+appended+anchors)
	}
	for name, l := range map[string]*Log{"pruning process": l, "new process": clockedLog(t, c, nil)} {
		if st := fullCheck(t, l, server); st.Broken != nil || st.First != lo || st.Head != hi {
			t.Errorf("%s: %+v, want %d..%d intact", name, st, lo, hi)
		}
	}
	t.Logf("%d CLI appends, %d of them while Prune ran", appended, during)
}
