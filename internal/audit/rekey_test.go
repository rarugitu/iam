package audit

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"path/filepath"
	"testing"
	"time"

	"github.com/rarugitu/iam/internal/store"
)

var thirdKey = bytes.Repeat([]byte{0x44}, 32)

// keyedLog is a Log under key with clock c.
func keyedLog(t *testing.T, key []byte, c *clock) *Log {
	t.Helper()
	l, err := New(key, slog.New(slog.NewJSONHandler(io.Discard, nil)), c.now)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

// rekey runs Tx.Rekey by the CLI, as `iam keys rotate --emergency` does
// first in its transaction, with the signing keys showing a replaced
// master key.
func rekey(t *testing.T, l *Log, s *store.Store) Rekeying {
	t.Helper()
	return rekeyWith(t, l, s, true)
}

func rekeyWith(t *testing.T, l *Log, s *store.Store, keyReplaced bool) Rekeying {
	t.Helper()
	var r Rekeying
	if err := l.Write(t.Context(), s, func(tx *Tx) error {
		var err error
		r, err = tx.Rekey(t.Context(), Actor{ID: ActorCLI}, keyReplaced)
		return err
	}); err != nil {
		t.Fatalf("Rekey: %v", err)
	}
	return r
}

func wantRekeyAnchor(t *testing.T, s *store.Store, seq int64, last Entry) {
	t.Helper()
	a := entryAt(t, s, seq)
	want := fmt.Sprintf("last_seq=%d last_hash=%x", last.Seq, last.Hash)
	if a.Action != ActionRekeyed || a.Actor != ActorCLI || a.Target != "" || a.Details != want ||
		!bytes.Equal(a.PrevHash, last.Hash) {
		t.Errorf("anchor %d = %+v, want details %q", seq, a, want)
	}
}

func wantOK(t *testing.T, name string, st Status, first, head, rekeyed int64) {
	t.Helper()
	if st.Broken != nil || st.First != first || st.Head != head || st.Rekeyed != rekeyed {
		t.Errorf("%s: %+v (broken %v), want entries %d..%d verified, rekeyed %d", name, st, st.Broken, first, head, rekeyed)
	}
}

func wantBroken(t *testing.T, name string, st Status, seq int64, reason string) {
	t.Helper()
	if st.Broken == nil || st.Broken.Seq != seq || st.Broken.Reason != reason {
		t.Errorf("%s: %+v, want entry %d %q", name, st.Broken, seq, reason)
	}
}

// PRD §5.8, §8: after a master-key replacement the emergency rotation
// appends an audit.rekeyed anchor naming the newest entry and its stored
// hash; the entries after it verify under the new key, the older ones
// are reported as unverifiable, and the old key can't verify the anchor.
func TestRekey(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	c := &clock{t: t0}
	old := keyedLog(t, masterKey, c)
	es := seed(t, old, s, 5)
	l := keyedLog(t, otherKey, c)
	wantBroken(t, "new key before rekeying", fullCheck(t, l, s), 1, "hash does not match the entry")

	if r := rekey(t, l, s); r.Last != 5 || r.Changed != 0 {
		t.Fatalf("Rekey = %+v, want last 5", r)
	}
	wantRekeyAnchor(t, s, 6, es[4])
	seed(t, l, s, 2) // 7, 8
	for name, l := range map[string]*Log{"same process": l, "new process": keyedLog(t, otherKey, c)} {
		wantOK(t, name, check(t, l, s), 6, 8, 5)
	}
	wantOK(t, "incremental", check(t, l, s), 6, 8, 5)
	seed(t, l, s, 1) // 9, verified from the checkpoint
	wantOK(t, "after another append", check(t, l, s), 6, 9, 5)
	// Incremental from the checkpoint even though entries 1..5 are still
	// there: a change to entry 7, already verified, shows only in the
	// full check (as without re-keying, Check's comment).
	e7 := entryAt(t, s, 7)
	sqlExec(t, s, `UPDATE audit_log SET details = 'x' WHERE seq = 7`)
	wantOK(t, "incremental, entry 7 changed", check(t, l, s), 6, 9, 5)
	wantBroken(t, "full, entry 7 changed", fullCheck(t, l, s), 7, "hash does not match the entry")
	sqlExec(t, s, `UPDATE audit_log SET details = ? WHERE seq = 7`, e7.Details)
	wantOK(t, "entry 7 restored", fullCheck(t, l, s), 6, 9, 5)

	// The old key (a stale server, a restored key) can't verify the anchor.
	wantBroken(t, "old key", check(t, keyedLog(t, masterKey, c), s), 6, "hash does not match the entry")

	// Under the new key, a second emergency rotation appends nothing.
	if r := rekey(t, l, s); r != (Rekeying{}) {
		t.Errorf("second Rekey under the same key = %+v, want none", r)
	}
	if _, hi := seqRange(t, s); hi != 9 {
		t.Errorf("head %d after a rekey under an unchanged key, want 9", hi)
	}
}

// No anchor unless a failing older chain backs it: an empty log, an
// unchanged key, and a log whose newest entries were changed while older
// ones still verify (an anchor would hide the change), or whose every
// entry was changed while the signing keys show no replaced master key.
// The other cases pass keyReplaced, so the log alone decides.
func TestRekeyNotWritten(t *testing.T) {
	for _, tc := range []struct {
		name    string
		prepare func(t *testing.T, l *Log, s *store.Store)
		changed int64
		broken  int64 // the entry Check reports afterwards; 0: intact
		// notReplaced: Rekey is told the key wasn't replaced, and must
		// say so.
		notReplaced bool
	}{
		{"empty log", func(*testing.T, *Log, *store.Store) {}, 0, 0, false},
		{"unchanged key", func(t *testing.T, l *Log, s *store.Store) { seed(t, l, s, 3) }, 0, 0, false},
		{"unchanged key after pruning", func(t *testing.T, l *Log, s *store.Store) {
			seed(t, l, s, 3)
			c := &clock{t: t0.Add(Retention + day)}
			l2 := keyedLog(t, masterKey, c)
			appendOne(t, l2, s, Event{Actor: ActorSystem, Action: "young"})
			if n := prune(t, l2, s); n != 3 {
				t.Fatalf("pruned %d", n)
			}
		}, 0, 0, false},
		{"newest entry changed", func(t *testing.T, l *Log, s *store.Store) {
			seed(t, l, s, 4)
			sqlExec(t, s, `UPDATE audit_log SET details = 'x' WHERE seq = 4`)
		}, 3, 4, false},
		{"newest entries replaced", func(t *testing.T, l *Log, s *store.Store) {
			seed(t, l, s, 4)
			seed(t, keyedLog(t, otherKey, &clock{t: t0}), s, 2) // 5, 6 under a foreign key
		}, 4, 5, false},
		{"every entry changed, key not replaced", func(t *testing.T, l *Log, s *store.Store) {
			seed(t, l, s, 4)
			sqlExec(t, s, `UPDATE audit_log SET hash = zeroblob(32)`)
		}, 0, 1, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
			l := keyedLog(t, masterKey, &clock{t: t0})
			tc.prepare(t, l, s)
			_, before := seqRange(t, s)
			if r := rekeyWith(t, l, s, !tc.notReplaced); r != (Rekeying{Changed: tc.changed, NotReplaced: tc.notReplaced}) {
				t.Errorf("Rekey = %+v, want changed %d, not replaced %v and no anchor", r, tc.changed, tc.notReplaced)
			}
			if _, hi := seqRange(t, s); hi != before {
				t.Errorf("head %d, want %d: an anchor was appended", hi, before)
			}
			st := check(t, keyedLog(t, masterKey, &clock{t: t0}), s)
			switch {
			case tc.broken == 0 && st.Broken != nil:
				t.Errorf("Check: %v", st.Broken)
			case tc.broken != 0 && (st.Broken == nil || st.Broken.Seq != tc.broken):
				t.Errorf("Check: %+v, want entry %d still reported", st.Broken, tc.broken)
			}
		})
	}
}

// The limit of the witness check (M5.R2): a database writer without the
// master key changes every entry's contents but keeps the stored hashes
// (and corrupts the sealed signing keys, so they look re-keyed). An
// emergency rotation under the unchanged key then anchors over the
// change, and the anchor's last_hash still equals entry N's original
// hash, the one the slog witness emitted. So that comparison shows only
// that nothing was removed from the end; the changed contents show only
// when an entry is compared with its witness line, which is what the
// --emergency output and the lost-master-key runbook say.
func TestRekeyHidesChangedContents(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	l := keyedLog(t, masterKey, &clock{t: t0})
	es := seed(t, l, s, 5)
	sqlExec(t, s, `UPDATE audit_log SET details = details || ' forged'`)

	if r := rekey(t, l, s); r.Last != 5 {
		t.Fatalf("Rekey = %+v, want an anchor over entry 5", r)
	}
	wantRekeyAnchor(t, s, 6, es[4])
	if a := entryAt(t, s, 6); a.Details != fmt.Sprintf(anchorFormat, 5, es[4].Hash) {
		t.Errorf("anchor details %q, want entry 5's original hash", a.Details)
	}
	wantOK(t, "after the anchor", fullCheck(t, l, s), 6, 6, 5)
	for _, e := range es {
		got := entryAt(t, s, e.Seq)
		if !bytes.Equal(got.Hash, e.Hash) || got.Details != e.Details+" forged" {
			t.Errorf("entry %d = %q hash %x, want the forged contents under the original hash %x", e.Seq, got.Details, got.Hash, e.Hash)
		}
	}
}

// Rekey runs in the caller's transaction: if the rotation it belongs to
// fails, no anchor is written.
func TestRekeyRollsBack(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	c := &clock{t: t0}
	seed(t, keyedLog(t, masterKey, c), s, 3)
	l := keyedLog(t, otherKey, c)
	boom := errors.New("rotation failed")
	err := l.Write(t.Context(), s, func(tx *Tx) error {
		if r, err := tx.Rekey(t.Context(), Actor{ID: ActorCLI}, true); err != nil || r.Last != 3 {
			t.Fatalf("Rekey = %+v, %v", r, err)
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatal(err)
	}
	if _, hi := seqRange(t, s); hi != 3 {
		t.Errorf("head %d after a rolled-back rekey, want 3", hi)
	}
}

// Tampering with or forging a rekeyed anchor, and changes after it, show.
// Each change is made after a check verified the chain (checkpoint: 8);
// a new process sees each, and Prune refuses.
func TestRekeyTampering(t *testing.T) {
	const forged = "hash does not match the entry"
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, l *Log, s *store.Store)
		seq    int64
		reason string
		// incremental: the change is to an entry the same process
		// verified, which only a full check sees (Check's comment).
		incremental bool
	}{
		{"anchor moved down over older entries", func(t *testing.T, _ *Log, s *store.Store) {
			sqlExec(t, s, `UPDATE audit_log SET details = ? WHERE seq = 6`, fmt.Sprintf(anchorFormat, 3, entryAt(t, s, 3).Hash))
		}, 6, forged, false},
		{"forged anchor with a bad hash", func(t *testing.T, l *Log, s *store.Store) {
			// A newer anchor would move the start past entry 7, so its
			// change would go unseen.
			sqlExec(t, s, `UPDATE audit_log SET details = 'x' WHERE seq = 7`)
			e := entryAt(t, s, 7)
			sqlExec(t, s, `UPDATE audit_log SET action = 'audit.rekeyed', details = ? WHERE seq = 8`,
				fmt.Sprintf(anchorFormat, 7, e.Hash))
		}, 8, forged, false},
		{"forged anchor appended", func(t *testing.T, _ *Log, s *store.Store) {
			h := entryAt(t, s, 8)
			sqlExec(t, s, `INSERT INTO audit_log (seq, time, actor, action, target, client_ip, details, prev_hash, hash)
				VALUES (9, 0, 'cli', 'audit.rekeyed', '', '', ?, ?, zeroblob(32))`,
				fmt.Sprintf(anchorFormat, 8, h.Hash), h.Hash)
		}, 9, forged, false},
		{"anchor deleted", func(t *testing.T, _ *Log, s *store.Store) {
			sqlExec(t, s, `DELETE FROM audit_log WHERE seq = 6`)
		}, 1, forged, false},
		{"entry after the anchor changed", func(t *testing.T, _ *Log, s *store.Store) {
			sqlExec(t, s, `UPDATE audit_log SET details = 'x' WHERE seq = 7`)
		}, 7, forged, true},
		{"entry after the anchor deleted", func(t *testing.T, _ *Log, s *store.Store) {
			sqlExec(t, s, `DELETE FROM audit_log WHERE seq = 7`)
		}, 7, "missing", false},
		// Only the master key (or a bug) could write these; they still
		// don't verify.
		{"authentic but naming an older entry", func(t *testing.T, l *Log, s *store.Store) {
			sqlExec(t, s, `UPDATE audit_log SET details = ? WHERE seq = 6`, fmt.Sprintf(anchorFormat, 4, entryAt(t, s, 4).Hash))
			rehash(t, l, s, 6)
		}, 6, "malformed audit.rekeyed entry", false},
		{"authentic but another hash", func(t *testing.T, l *Log, s *store.Store) {
			sqlExec(t, s, `UPDATE audit_log SET details = ? WHERE seq = 6`, fmt.Sprintf(anchorFormat, 5, make([]byte, 32)))
			rehash(t, l, s, 6)
		}, 6, "malformed audit.rekeyed entry", false},
		{"authentic but non-canonical", func(t *testing.T, l *Log, s *store.Store) {
			sqlExec(t, s, `UPDATE audit_log SET details = details || ' ' WHERE seq = 6`)
			rehash(t, l, s, 6)
		}, 6, "malformed audit.rekeyed entry", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
			c := &clock{t: t0}
			seed(t, keyedLog(t, masterKey, c), s, 5)
			l := keyedLog(t, otherKey, c)
			rekey(t, l, s)   // 6
			seed(t, l, s, 2) // 7, 8
			wantOK(t, "before", check(t, l, s), 6, 8, 5)
			tc.change(t, l, s)
			wantBroken(t, "new process", check(t, keyedLog(t, otherKey, c), s), tc.seq, tc.reason)
			if st := check(t, l, s); st.Broken == nil && !tc.incremental {
				t.Error("same process: intact")
			}
			wantBroken(t, "full", fullCheck(t, l, s), tc.seq, tc.reason)
			c.set(t0.Add(2 * Retention))
			if _, err := l.Prune(t.Context(), s); !errors.Is(err, ErrChainBroken) {
				t.Errorf("Prune: %v, want ErrChainBroken", err)
			}
		})
	}
}

// Pruning keeps running after a re-keying (PRD §5.8): it deletes the
// unverifiable entries by age, and the start moves from the rekeyed
// anchor to the pruned one once it covers them. audit.pruned entries
// written under the replaced key are ignored; entries deleted by one
// written under the new key may not come back.
func TestPruneAfterRekey(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	c := &clock{t: t0}
	old := keyedLog(t, masterKey, c)
	seed(t, old, s, 3) // 1..3 at t0
	c.set(t0.Add(Retention + day))
	seed(t, old, s, 1) // 4
	if n := prune(t, old, s); n != 3 {
		t.Fatalf("old key: pruned %d", n)
	}
	// 5: audit.pruned under the old key. 6, 7 at t0+Retention+day+100d.
	c.set(t0.Add(Retention + 100*day))
	es := seed(t, old, s, 2) // 6, 7
	c.set(t0.Add(Retention + 200*day))

	l := keyedLog(t, otherKey, c)
	if r := rekey(t, l, s); r.Last != 7 {
		t.Fatalf("Rekey = %+v, want last 7", r)
	}
	wantRekeyAnchor(t, s, 8, es[1])
	seed(t, l, s, 2) // 9, 10
	wantOK(t, "rekeyed", check(t, keyedLog(t, otherKey, c), s), 8, 10, 7)
	if n := prune(t, l, s); n != 0 {
		t.Fatalf("nothing old yet: pruned %d", n)
	}

	// A year after 4 and 5: they go, 6 and 7 stay; still unverifiable.
	c.set(t0.Add(2*Retention + 2*day))
	e5 := entryAt(t, s, 5)
	if n := prune(t, l, s); n != 2 {
		t.Fatalf("pruned %d, want 2 (4, 5)", n)
	}
	wantAnchor(t, s, 11, e5)
	for name, l := range map[string]*Log{"same process": l, "new process": keyedLog(t, otherKey, c)} {
		wantOK(t, name+", partly pruned", check(t, l, s), 8, 11, 7)
	}
	// An entry the new key's pruning deleted may not come back, although
	// entries before the rekeyed anchor are allowed.
	sqlExec(t, s, `INSERT INTO audit_log (seq, time, actor, action, target, client_ip, details, prev_hash, hash)
		VALUES (4, 0, 'cli', 'user.created', '', '', '', zeroblob(32), zeroblob(32))`)
	wantBroken(t, "entry put back", check(t, keyedLog(t, otherKey, c), s), 4,
		"present although an earlier audit.pruned entry deleted it")
	sqlExec(t, s, `DELETE FROM audit_log WHERE seq = 4`)

	// 6 and 7 go: the pruned anchor now covers the rekeyed one's entries
	// and verification starts from it.
	c.set(t0.Add(2*Retention + 150*day))
	if n := prune(t, l, s); n != 2 {
		t.Fatalf("pruned %d, want 2 (6, 7)", n)
	}
	wantAnchor(t, s, 12, es[1])
	wantOK(t, "unverifiable entries pruned", check(t, keyedLog(t, otherKey, c), s), 8, 12, 0)

	// The rekeyed anchor itself goes by age too (11 is younger).
	c.set(t0.Add(2*Retention + 300*day))
	e10 := entryAt(t, s, 10)
	if n := prune(t, l, s); n != 3 {
		t.Fatalf("pruned %d, want 3 (8..10)", n)
	}
	wantAnchor(t, s, 13, e10)
	wantOK(t, "anchor pruned", check(t, keyedLog(t, otherKey, c), s), 11, 13, 0)
}

// A second replacement: the newest rekeyed anchor counts, the one written
// under the key replaced in between is not read, and removing the newest
// doesn't bring the older one back into force.
func TestRekeyTwice(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	c := &clock{t: t0}
	seed(t, keyedLog(t, masterKey, c), s, 2) // 1, 2
	b := keyedLog(t, otherKey, c)
	rekey(t, b, s)   // 3
	seed(t, b, s, 2) // 4, 5
	l := keyedLog(t, thirdKey, c)
	if r := rekey(t, l, s); r.Last != 5 {
		t.Fatalf("second Rekey = %+v, want last 5", r)
	}
	seed(t, l, s, 1) // 7
	wantOK(t, "after the second replacement", check(t, keyedLog(t, thirdKey, c), s), 6, 7, 5)
	sqlExec(t, s, `DELETE FROM audit_log WHERE seq = 6`)
	wantBroken(t, "newest anchor deleted", check(t, keyedLog(t, thirdKey, c), s), 3, "hash does not match the entry")
}

// The M4.03 scenario at the package level: entries, a pruned anchor and a
// full year under the old key, then the replacement: Verify from the
// anchor passes and the daily prune no longer refuses.
func TestRekeyRestoresPruning(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	c := &clock{t: t0}
	seed(t, keyedLog(t, masterKey, c), s, 3)
	c.set(t0.Add(10 * day))
	l := keyedLog(t, otherKey, c)
	if _, err := l.Prune(t.Context(), s); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("Prune before rekeying: %v, want ErrChainBroken", err)
	}
	rekey(t, l, s)
	if err := l.Verify(t.Context(), s, 4, 4); err != nil {
		t.Fatalf("Verify from the anchor: %v", err)
	}
	c.set(t0.Add(Retention + time.Hour))
	if n := prune(t, l, s); n != 3 {
		t.Fatalf("pruned %d, want 3", n)
	}
}

// Entries written under the replaced key can't be verified, so changing
// them must not stop pruning or break the chain after it: a changed hash
// on the entry the rekeyed anchor names is not carried into the pruned
// anchor, and a missing entry is skipped.
func TestPruneAfterRekeyChangedOldEntries(t *testing.T) {
	for _, tc := range []struct {
		name    string
		change  string
		pruned  int64
		anchor  int64 // the pruned anchor's last_seq
		rekeyed int64 // Status.Rekeyed afterwards
	}{
		{"hash of the named entry changed", `UPDATE audit_log SET hash = zeroblob(32) WHERE seq = 5`, 5, 5, 0},
		{"named entry deleted", `DELETE FROM audit_log WHERE seq = 5`, 4, 4, 5},
		{"middle entry deleted", `DELETE FROM audit_log WHERE seq = 3`, 4, 5, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
			c := &clock{t: t0}
			es := seed(t, keyedLog(t, masterKey, c), s, 5) // 1..5 at t0
			c.set(t0.Add(10 * day))
			l := keyedLog(t, otherKey, c)
			rekey(t, l, s)   // 6
			seed(t, l, s, 1) // 7
			sqlExec(t, s, tc.change)
			wantOK(t, "after the change", check(t, keyedLog(t, otherKey, c), s), 6, 7, 5)
			c.set(t0.Add(Retention + day))
			if n := prune(t, l, s); n != tc.pruned {
				t.Fatalf("pruned %d, want %d", n, tc.pruned)
			}
			// es holds the hashes as written, before the change.
			wantAnchor(t, s, 8, es[tc.anchor-1])
			for name, l := range map[string]*Log{"same process": l, "new process": keyedLog(t, otherKey, c)} {
				wantOK(t, name, check(t, l, s), 6, 8, tc.rekeyed)
			}
		})
	}
}

// Entries below a rekeyed anchor can't be verified, so neither can their
// stored time: one set to 2100 must not stop pruning (PRD §5.8). Their
// age is the earlier of the stored time and the anchor entry's, which
// verifies; a young anchor still keeps them.
func TestPruneAfterRekeyFutureTime(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	c := &clock{t: t0}
	seed(t, keyedLog(t, masterKey, c), s, 3)                              // 1..3 at t0
	sqlExec(t, s, `UPDATE audit_log SET time = 4102444800 WHERE seq = 2`) // 2100-01-01
	c.set(t0.Add(10 * day))
	l := keyedLog(t, otherKey, c)
	rekey(t, l, s) // 4 at t0+10d
	c.set(t0.Add(30 * day))
	seed(t, l, s, 1) // 5
	wantOK(t, "rekeyed", check(t, keyedLog(t, otherKey, c), s), 4, 5, 3)

	// A year after 1 but not after the anchor: only 1 goes, and 2's
	// stored time keeps 3 as well.
	c.set(t0.Add(Retention + day))
	e1 := entryAt(t, s, 1)
	if n := prune(t, l, s); n != 1 {
		t.Fatalf("pruned %d, want 1 (1)", n)
	}
	wantAnchor(t, s, 6, e1)

	// A year after the anchor: 2 goes despite its stored time, with 3
	// and the anchor itself.
	c.set(t0.Add(Retention + 11*day))
	e4 := entryAt(t, s, 4)
	if n := prune(t, l, s); n != 3 {
		t.Fatalf("pruned %d, want 3 (2..4)", n)
	}
	wantAnchor(t, s, 7, e4)
	if lo, hi := seqRange(t, s); lo != 5 || hi != 7 {
		t.Errorf("entries %d..%d, want 5..7", lo, hi)
	}
	wantOK(t, "pruned", check(t, keyedLog(t, otherKey, c), s), 5, 7, 0)
}
