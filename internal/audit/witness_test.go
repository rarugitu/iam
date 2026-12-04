package audit

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rarugitu/iam/internal/store"
)

// lockedBuffer lets the test read what the witness goroutine writes.
type lockedBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (b *lockedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *lockedBuffer) snapshot() *bytes.Buffer {
	b.mu.Lock()
	defer b.mu.Unlock()
	return bytes.NewBuffer(bytes.Clone(b.b.Bytes()))
}

// witnessEnv is a server-style Log and a CLI-style Log, each with its own
// store.Store on the same database file, as `iam serve` and a `kubectl
// exec` CLI command have.
type witnessEnv struct {
	t         *testing.T
	server    *store.Store
	cli       *store.Store
	serverLog *Log
	cliLog    *Log
	serverOut *lockedBuffer
	cliOut    *bytes.Buffer
}

func newWitnessEnv(t *testing.T) *witnessEnv {
	t.Helper()
	path := filepath.Join(t.TempDir(), "iam.db")
	e := &witnessEnv{t: t, serverOut: &lockedBuffer{}, cliOut: &bytes.Buffer{}}
	e.server = openStore(t, path)
	e.cli = openStore(t, path)
	var err error
	e.serverLog, err = New(masterKey, slog.New(slog.NewJSONHandler(e.serverOut, nil)), fixedClock)
	if err != nil {
		t.Fatal(err)
	}
	e.cliLog = newLog(t, masterKey, e.cliOut)
	return e
}

func (e *witnessEnv) start(every time.Duration) func() {
	e.t.Helper()
	stop, err := e.serverLog.Witness(e.t.Context(), e.server, every)
	if err != nil {
		e.t.Fatalf("Witness: %v", err)
	}
	e.t.Cleanup(stop)
	return stop
}

// cliAppend appends one entry through the CLI's own store and Log.
func (e *witnessEnv) cliAppend(action string) Entry {
	e.t.Helper()
	return appendOne(e.t, e.cliLog, e.cli, Event{Actor: ActorCLI, Action: action, Target: subA})
}

func (e *witnessEnv) serverAppend(action string) Entry {
	e.t.Helper()
	return appendOne(e.t, e.serverLog, e.server, Event{Actor: ActorSystem, Action: action})
}

// seen returns the server's witness records as seq -> hash, failing on a
// record emitted twice or out of order.
func (e *witnessEnv) seen() (map[int64]string, []int64) {
	e.t.Helper()
	hashes := map[int64]string{}
	var order []int64
	for _, r := range witness(e.t, e.serverOut.snapshot()) {
		if r["msg"] != "audit" {
			e.t.Fatalf("unexpected server log record: %v", r)
		}
		seq := int64(r["seq"].(float64))
		// Every line carries the fingerprint of the server's master key,
		// also for entries other processes appended (PRD §5.8 Witness).
		if fp := r["master_key_fingerprint"]; fp != e.serverLog.Fingerprint() {
			e.t.Fatalf("entry %d witnessed with master_key_fingerprint %v, want %s", seq, fp, e.serverLog.Fingerprint())
		}
		if _, dup := hashes[seq]; dup {
			e.t.Fatalf("entry %d witnessed twice", seq)
		}
		if n := len(order); n > 0 && seq <= order[n-1] {
			e.t.Fatalf("witness order %v then %d", order, seq)
		}
		hashes[seq] = r["hash"].(string)
		order = append(order, seq)
	}
	return hashes, order
}

func (e *witnessEnv) wantSeen(want ...Entry) {
	e.t.Helper()
	hashes, order := e.seen()
	if len(order) != len(want) {
		e.t.Fatalf("witnessed seqs %v, want %d entries", order, len(want))
	}
	for i, w := range want {
		if order[i] != w.Seq || hashes[w.Seq] != hex.EncodeToString(w.Hash) {
			e.t.Fatalf("witness record %d = seq %d hash %s, want seq %d hash %x",
				i, order[i], hashes[order[i]], w.Seq, w.Hash)
		}
	}
}

// An entry appended through a second store.Store reaches the server's
// logger, hash included, within one poll (PRD §5.8 Witness).
func TestWitnessPollsOtherWriters(t *testing.T) {
	const every = 50 * time.Millisecond
	e := newWitnessEnv(t)
	e.start(every)
	ent := e.cliAppend("user.created")

	deadline := time.Now().Add(every + time.Second) // one poll, plus scheduling slack
	for {
		if hashes, _ := e.seen(); hashes[ent.Seq] != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("CLI entry not witnessed within one poll; server log: %s", e.serverOut.snapshot())
		}
		time.Sleep(5 * time.Millisecond)
	}
	e.wantSeen(ent)
	// The witness record carries the whole entry, not just the hash.
	r := witness(t, e.serverOut.snapshot())[0]
	if r["actor"] != ActorCLI || r["action"] != "user.created" || r["target"] != subA ||
		r["prev_hash"] != hex.EncodeToString(ent.PrevHash) {
		t.Errorf("witness record = %v", r)
	}
}

// Start-up emits the current chain head and nothing older; an empty chain
// emits nothing.
func TestWitnessStartEmitsHead(t *testing.T) {
	t.Run("empty", func(t *testing.T) {
		e := newWitnessEnv(t)
		e.start(time.Hour)
		e.wantSeen()
		first := e.serverAppend("key.rotated")
		e.wantSeen(first)
	})
	t.Run("existing chain", func(t *testing.T) {
		e := newWitnessEnv(t)
		e.cliAppend("user.created")
		e.cliAppend("link.issued")
		head := e.cliAppend("role.granted")
		e.start(time.Hour)
		e.wantSeen(head)
	})
}

// A server append also emits the entries other processes appended before
// it, in order, each once, without waiting for the poll.
func TestWitnessOnServerAppend(t *testing.T) {
	e := newWitnessEnv(t)
	e.start(time.Hour) // no poll during the test
	c1 := e.cliAppend("user.created")
	c2 := e.cliAppend("link.issued")
	s3 := e.serverAppend("login.succeeded")
	e.wantSeen(c1, c2, s3)
	s4 := e.serverAppend("login.succeeded")
	e.wantSeen(c1, c2, s3, s4)
}

// A rolled-back server transaction emits nothing and does not move the
// cursor: the next entry, which reuses the sequence number, is witnessed.
func TestWitnessRollback(t *testing.T) {
	e := newWitnessEnv(t)
	e.start(time.Hour)
	boom := errors.New("boom")
	err := e.serverLog.Write(t.Context(), e.server, func(tx *Tx) error {
		if _, err := tx.Append(t.Context(), Event{Actor: ActorSystem, Action: "key.rotated"}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("Write error = %v", err)
	}
	e.wantSeen()
	c1 := e.cliAppend("user.created")
	s2 := e.serverAppend("key.rotated")
	e.wantSeen(c1, s2)
}

// stop does a final catch-up, so an entry appended just before shutdown is
// still witnessed.
func TestWitnessStopCatchesUp(t *testing.T) {
	e := newWitnessEnv(t)
	stop := e.start(time.Hour) // only stop's catch-up can emit c1
	c1 := e.cliAppend("user.created")
	stop()
	e.wantSeen(c1)
	stop() // idempotent
}

// After stop the poll is gone: later entries are not emitted.
func TestWitnessNothingAfterStop(t *testing.T) {
	e := newWitnessEnv(t)
	stop := e.start(time.Millisecond)
	c1 := e.cliAppend("user.created")
	stop()
	e.cliAppend("link.issued")
	time.Sleep(50 * time.Millisecond) // 50 polls, had it kept running
	e.wantSeen(c1)
}

// Cancelling the server's context (SIGTERM) does not stop the poll: CLI
// entries appended while requests drain are still witnessed.
func TestWitnessPollsAfterCancel(t *testing.T) {
	e := newWitnessEnv(t)
	ctx, cancel := context.WithCancel(t.Context())
	stop, err := e.serverLog.Witness(ctx, e.server, 10*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	cancel()
	c1 := e.cliAppend("user.created")
	deadline := time.Now().Add(2 * time.Second)
	for {
		if hashes, _ := e.seen(); hashes[c1.Seq] != "" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("entry appended after cancel was not witnessed by the poll")
		}
		time.Sleep(5 * time.Millisecond)
	}
	e.wantSeen(c1)
}

// A Write on another store than the witnessed one still emits its own
// entries.
func TestWitnessWriteOtherStore(t *testing.T) {
	e := newWitnessEnv(t)
	e.start(time.Hour)
	other := openStore(t, filepath.Join(t.TempDir(), "other.db"))
	o1 := appendOne(t, e.serverLog, other, Event{Actor: ActorSystem, Action: "key.rotated"})
	e.wantSeen(o1)
}

// records returns the server log as (msg, seq, hash) triples, duplicates
// and errors included.
func (e *witnessEnv) records() []string {
	e.t.Helper()
	var out []string
	for _, r := range witness(e.t, e.serverOut.snapshot()) {
		switch r["msg"] {
		case "audit":
			out = append(out, fmt.Sprintf("audit %v %v", r["seq"], r["hash"]))
		default:
			out = append(out, fmt.Sprintf("%v %v", r["msg"], r["last_witnessed_seq"]))
		}
	}
	return out
}

func auditRecord(en Entry) string { return fmt.Sprintf("audit %d %x", en.Seq, en.Hash) }

// Replacing the newest entries behind the server's back (delete, then
// append again at the same sequence numbers) is logged as an error and the
// replacement is witnessed, so the log holds both versions (PRD §5.8).
func TestWitnessDetectsReplacedHead(t *testing.T) {
	e := newWitnessEnv(t)
	e.start(time.Hour)
	c1 := e.cliAppend("user.created")
	c2 := e.cliAppend("link.issued")
	s3 := e.serverAppend("login.succeeded")
	sqlExec(t, e.cli, `DELETE FROM audit_log WHERE seq >= 2`)
	r2 := e.cliAppend("user.deleted")
	r3 := e.cliAppend("user.edited")
	e.serverLog.catchUp(t.Context())

	want := []string{
		auditRecord(c1), auditRecord(c2), auditRecord(s3),
		"audit witness: last witnessed entry changed or is gone 3",
		auditRecord(r3),
	}
	if got := e.records(); !slices.Equal(got, want) {
		t.Fatalf("server log:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	_ = r2 // below the cursor: covered by r3's prev_hash, not re-emitted
}

// A chain that got shorter (newest entries deleted or the file rolled back)
// is logged as an error and its new head is witnessed; later entries that
// reuse the sequence numbers are witnessed too.
func TestWitnessDetectsShorterChain(t *testing.T) {
	e := newWitnessEnv(t)
	e.start(time.Hour)
	c1 := e.cliAppend("user.created")
	c2 := e.cliAppend("link.issued")
	c3 := e.cliAppend("role.granted")
	e.serverLog.catchUp(t.Context())
	sqlExec(t, e.cli, `DELETE FROM audit_log WHERE seq >= 2`)
	e.serverLog.catchUp(t.Context())
	n2 := e.serverAppend("key.rotated")

	want := []string{
		auditRecord(c1), auditRecord(c2), auditRecord(c3),
		"audit witness: last witnessed entry changed or is gone 3",
		auditRecord(c1),
		auditRecord(n2),
	}
	if got := e.records(); !slices.Equal(got, want) {
		t.Fatalf("server log:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// Deleting every entry leaves nothing to emit but is still logged.
func TestWitnessDetectsEmptiedChain(t *testing.T) {
	e := newWitnessEnv(t)
	e.start(time.Hour)
	c1 := e.cliAppend("user.created")
	e.serverLog.catchUp(t.Context())
	sqlExec(t, e.cli, `DELETE FROM audit_log`)
	e.serverLog.catchUp(t.Context())
	n1 := e.serverAppend("key.rotated")
	want := []string{
		auditRecord(c1),
		"audit witness: last witnessed entry changed or is gone 1",
		auditRecord(n1),
	}
	if got := e.records(); !slices.Equal(got, want) {
		t.Fatalf("server log:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

// More entries than one catch-up batch are all emitted, in order.
func TestWitnessLargeBacklog(t *testing.T) {
	e := newWitnessEnv(t)
	e.start(time.Hour)
	n := witnessBatch*2 + 7
	err := e.cliLog.Write(t.Context(), e.cli, func(tx *Tx) error {
		for i := range n {
			if _, err := tx.Append(t.Context(), Event{Actor: ActorCLI, Action: fmt.Sprintf("bulk.%d", i)}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	last := e.serverAppend("key.rotated")
	_, order := e.seen()
	if len(order) != n+1 || order[0] != 1 || order[len(order)-1] != last.Seq {
		t.Fatalf("witnessed %d entries (%v .. %v), want 1..%d", len(order), order[0], order[len(order)-1], last.Seq)
	}
}

// Concurrent server appends, CLI appends and polls witness every entry
// exactly once, in sequence order.
func TestWitnessConcurrent(t *testing.T) {
	e := newWitnessEnv(t)
	stop := e.start(time.Millisecond)
	const perWriter = 25
	var wg sync.WaitGroup
	for range 3 {
		wg.Go(func() {
			for range perWriter {
				e.serverAppend("login.succeeded")
			}
		})
	}
	wg.Go(func() {
		for range perWriter {
			e.cliAppend("user.created")
		}
	})
	wg.Wait()
	stop()
	_, order := e.seen() // fails on duplicates or disorder
	if want := 4 * perWriter; len(order) != want || order[0] != 1 || order[want-1] != int64(want) {
		t.Fatalf("witnessed %d entries, want 1..%d: %v", len(order), want, order)
	}
	if err := e.serverLog.Verify(t.Context(), e.server, 1, 4*perWriter); err != nil {
		t.Fatalf("Verify: %v", err)
	}
}

func TestWitnessRejectsBadStart(t *testing.T) {
	e := newWitnessEnv(t)
	if _, err := e.serverLog.Witness(t.Context(), e.server, 0); err == nil {
		t.Error("zero poll interval accepted")
	}
	e.start(time.Hour)
	if _, err := e.serverLog.Witness(t.Context(), e.server, time.Hour); err == nil {
		t.Error("second Witness accepted")
	}
}
