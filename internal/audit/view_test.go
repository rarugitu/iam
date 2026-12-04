package audit

import (
	"bytes"
	"database/sql"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/rarugitu/iam/internal/store"
)

const subB = "0193a1b2-0000-7000-8000-00000000000b"

func list(t *testing.T, s *store.Store, before int64, limit int) []Listed {
	t.Helper()
	var out []Listed
	err := s.Read(t.Context(), func(tx *sql.Tx) error {
		var err error
		out, err = List(t.Context(), tx, before, limit)
		return err
	})
	if err != nil {
		t.Fatalf("List(%d, %d): %v", before, limit, err)
	}
	return out
}

func seqs(es []Listed) []int64 {
	out := []int64{}
	for _, e := range es {
		out = append(out, e.Seq)
	}
	return out
}

// Pages run newest first and are keyed by sequence number, so appending
// while paging doesn't shift a page.
func TestListPages(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	l := newLog(t, masterKey, nil)
	if got := list(t, s, 0, 10); len(got) != 0 {
		t.Fatalf("empty log: %v", seqs(got))
	}
	seed(t, l, s, 5)
	for _, tc := range []struct {
		before int64
		limit  int
		want   []int64
	}{
		{0, 2, []int64{5, 4}},
		{-1, 2, []int64{5, 4}},
		{4, 2, []int64{3, 2}},
		{2, 2, []int64{1}},
		{1, 2, []int64{}},
		{100, 10, []int64{5, 4, 3, 2, 1}},
	} {
		if got := seqs(list(t, s, tc.before, tc.limit)); fmt.Sprint(got) != fmt.Sprint(tc.want) {
			t.Errorf("List(%d, %d) = %v, want %v", tc.before, tc.limit, got, tc.want)
		}
	}
	seed(t, l, s, 1)
	if got := seqs(list(t, s, 4, 2)); fmt.Sprint(got) != "[3 2]" {
		t.Errorf("page after an append = %v, want [3 2]", got)
	}
	e := list(t, s, 0, 1)[0]
	if e.Seq != 6 || e.Actor != ActorCLI || e.Action != "user.created" || e.Target != subA ||
		e.ClientIP != "10.0.0.1:443" || e.Details != "a" || len(e.Hash) != 32 || len(e.PrevHash) != 32 {
		t.Errorf("newest entry = %+v", e)
	}
}

// Actors and user targets show the username; a client_id that looks like
// a sub, a deleted user, cli and system don't.
func TestListNames(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	l := newLog(t, masterKey, nil)
	sqlExec(t, s, `INSERT INTO users (sub, username, status) VALUES (?, 'alice', 'active'), (?, 'bob', 'active')`, subA, subB)
	for _, ev := range []Event{
		{Actor: subA, Action: "user.created", Target: subB},
		{Actor: subA, Action: "client.created", Target: subB},
		{Actor: ActorSystem, Action: "key.created", Target: subB},
		{Actor: subB, Action: "login.succeeded", Target: subB},
		{Actor: ActorCLI, Action: "role.granted", Target: subA},
		{Actor: subA, Action: "role.created", Target: subB},
		{Actor: subA, Action: "passkey.added", Target: subA},
		{Actor: subA, Action: "session.ended", Target: subB},
		{Actor: subA, Action: "link.issued", Target: subB},
	} {
		appendOne(t, l, s, ev)
	}
	sqlExec(t, s, `DELETE FROM users WHERE sub = ?`, subB)
	appendOne(t, l, s, Event{Actor: subA, Action: "user.deleted", Target: subB})
	want := map[int64][2]string{
		1:  {"alice", ""}, // bob is deleted by now
		2:  {"alice", ""}, // target is a client
		3:  {"", ""},
		4:  {"", ""},
		5:  {"", "alice"},
		6:  {"alice", ""}, // target is a client
		7:  {"alice", "alice"},
		8:  {"alice", ""},
		9:  {"alice", ""},
		10: {"alice", ""},
	}
	for _, e := range list(t, s, 0, 20) {
		if got := [2]string{e.ActorName, e.TargetName}; got != want[e.Seq] {
			t.Errorf("entry %d (%s): names %q, want %q", e.Seq, e.Action, got, want[e.Seq])
		}
	}
	// With bob present, every user-target action resolves him.
	sqlExec(t, s, `INSERT INTO users (sub, username, status) VALUES (?, 'bob', 'active')`, subB)
	for _, e := range list(t, s, 0, 20) {
		userTarget := map[string]bool{"user.created": true, "login.succeeded": true, "session.ended": true,
			"link.issued": true, "user.deleted": true}[e.Action]
		if got := e.TargetName == "bob"; got != userTarget {
			t.Errorf("entry %d (%s): target name %q", e.Seq, e.Action, e.TargetName)
		}
	}
}

func check(t *testing.T, l *Log, s *store.Store) Status {
	t.Helper()
	st, err := l.Check(t.Context(), s)
	if err != nil {
		t.Fatalf("Check: %v", err)
	}
	return st
}

// fullCheck verifies from the anchor, ignoring l's checkpoint, as a new
// process or the daily Prune does.
func fullCheck(t *testing.T, l *Log, s *store.Store) Status {
	t.Helper()
	if err := l.cp.lock(t.Context()); err != nil {
		t.Fatal(err)
	}
	defer l.cp.unlock()
	st, err := l.check(t.Context(), s, true)
	if err != nil {
		t.Fatalf("full check: %v", err)
	}
	return st
}

func TestCheck(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	l := newLog(t, masterKey, nil)
	if st := check(t, l, s); st.First != 0 || st.Head != 0 || st.HeadHash != nil || st.Broken != nil {
		t.Errorf("empty log: %+v", st)
	}
	es := seed(t, l, s, 4)
	if st := check(t, l, s); st.First != 1 || st.Head != 4 || !bytes.Equal(st.HeadHash, es[3].Hash) || st.Broken != nil {
		t.Errorf("intact log: %+v", st)
	}
	// Another master key can't verify anything.
	if st := check(t, newLog(t, otherKey, nil), s); st.Broken == nil || st.Broken.Seq != 1 {
		t.Errorf("other key: %+v", st)
	}
	sqlExec(t, s, `UPDATE audit_log SET details = 'x' WHERE seq = 2`)
	if st := check(t, newLog(t, masterKey, nil), s); st.Head != 4 || st.Broken == nil || st.Broken.Seq != 2 ||
		st.Broken.Reason != "hash does not match the entry" {
		t.Errorf("tampered entry: %+v", st.Broken)
	}
	sqlExec(t, s, `DELETE FROM audit_log WHERE seq = 2`)
	if st := check(t, newLog(t, masterKey, nil), s); st.Broken == nil || st.Broken.Seq != 2 || st.Broken.Reason != "missing" {
		t.Errorf("deleted entry: %+v", st.Broken)
	}
}

// PRD §5.8: verification is incremental from the last verified
// checkpoint. Check doesn't reread verified entries (so a changed one
// shows only in a full check), but a deleted one, a changed checkpoint
// entry and new entries are all checked.
func TestCheckIncremental(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change string
		seq    int64  // the first bad entry, which Check reports
		reason string // "" when only a full check sees the change
	}{
		{"changed verified entry", `UPDATE audit_log SET details = 'x' WHERE seq = 2`, 2, ""},
		{"deleted verified entry", `DELETE FROM audit_log WHERE seq = 2`, 2, "missing"},
		{"deleted first entry", `DELETE FROM audit_log WHERE seq = 1`, 1, "missing"},
		{"changed checkpoint hash", `UPDATE audit_log SET hash = zeroblob(32) WHERE seq = 4`, 4, "hash does not match the entry"},
		{"changed new entry", `UPDATE audit_log SET details = 'x' WHERE seq = 5`, 5, "hash does not match the entry"},
		{"deleted new entry", `DELETE FROM audit_log WHERE seq = 5`, 5, "missing"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
			l := newLog(t, masterKey, nil)
			seed(t, l, s, 4)
			if st := check(t, l, s); st.Broken != nil {
				t.Fatalf("intact: %+v", st.Broken)
			}
			seed(t, l, s, 2) // entries 5 and 6 are new to the checkpoint
			sqlExec(t, s, tc.change)
			st := check(t, l, s)
			switch {
			case tc.reason == "" && st.Broken != nil:
				t.Errorf("Check reread a verified entry: %+v", st.Broken)
			case tc.reason != "" && (st.Broken == nil || st.Broken.Seq != tc.seq || st.Broken.Reason != tc.reason):
				t.Errorf("Check: %+v, want entry %d %q", st.Broken, tc.seq, tc.reason)
			}
			// A full check sees every change, and a failure drops the
			// checkpoint, so later Checks keep reporting it.
			for i, st := range []Status{fullCheck(t, l, s), check(t, l, s)} {
				if st.Broken == nil || st.Broken.Seq != tc.seq {
					t.Errorf("check %d after the full check: %+v, want entry %d", i, st.Broken, tc.seq)
				}
			}
		})
	}
}

// A restore from a backup moves the head back, and later entries differ
// from the ones this process verified: Check starts over and accepts the
// restored chain.
func TestCheckAfterRestore(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	l := newLog(t, masterKey, nil)
	seed(t, l, s, 6)
	if st := check(t, l, s); st.Head != 6 || st.Broken != nil {
		t.Fatalf("before restore: %+v", st)
	}
	sqlExec(t, s, `DELETE FROM audit_log WHERE seq > 3`) // the backup's state
	seed(t, l, s, 3)                                     // entries 4..6 again, other times would differ
	sqlExec(t, s, `DELETE FROM audit_log WHERE seq > 4`)
	for range 3 { // entry 6 differs from the checkpoint; 7 links to the new 6
		appendOne(t, l, s, Event{Actor: ActorSystem, Action: "other"})
	}
	if st := check(t, l, s); st.Head != 7 || st.Broken != nil {
		t.Errorf("after restore: %+v", st)
	}
}

// PRD §5.8: removing the newest entries can't be detected from the
// database alone; the head moves back, and only the slog witness shows it.
func TestCheckCannotDetectTruncatedTail(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	l := newLog(t, masterKey, nil)
	es := seed(t, l, s, 4)
	sqlExec(t, s, `DELETE FROM audit_log WHERE seq > 2`)
	if st := check(t, l, s); st.Head != 2 || !bytes.Equal(st.HeadHash, es[1].Hash) || st.Broken != nil {
		t.Errorf("truncated log: %+v", st)
	}
}

// Verification reads verifyChunk entries per transaction and carries the
// verified hash across chunks, so a break on either side of a chunk
// boundary is still found.
func TestVerifyAcrossChunks(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	l := newLog(t, masterKey, nil)
	n := 2*verifyChunk + 3
	err := l.Write(t.Context(), s, func(tx *Tx) error {
		for i := range n {
			if _, err := tx.Append(t.Context(), Event{Actor: ActorSystem, Action: "test", Details: fmt.Sprint(i)}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if st := check(t, l, s); st.Head != int64(n) || st.Broken != nil {
		t.Fatalf("intact log: head %d, %+v", st.Head, st.Broken)
	}
	// Each check below starts from entry 1, as a new process would.
	check := func(t *testing.T, _ *Log, s *store.Store) Status { return fullCheck(t, l, s) }
	if err := l.Verify(t.Context(), s, verifyChunk+5, int64(n)); err != nil {
		t.Errorf("Verify from the middle: %v", err)
	}
	for _, seq := range []int64{verifyChunk, verifyChunk + 1, 2 * verifyChunk, int64(n)} {
		t.Run(fmt.Sprint(seq), func(t *testing.T) {
			sqlExec(t, s, `UPDATE audit_log SET details = details || 'x' WHERE seq = ?`, seq)
			defer sqlExec(t, s, `UPDATE audit_log SET details = substr(details, 1, length(details) - 1) WHERE seq = ?`, seq)
			if st := check(t, l, s); st.Broken == nil || st.Broken.Seq != seq {
				t.Errorf("tampered %d: %+v", seq, st.Broken)
			}
		})
	}
	// An entry at the end of a chunk changed and rehashed (as if with
	// the key) still verifies itself, but the next chunk's first entry
	// no longer links to it: the hash carried across is the one verified.
	var last Entry
	if err := s.Read(t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(t.Context(), `SELECT `+entryColumns+` FROM audit_log WHERE seq = ?`, verifyChunk).
			Scan(&last.Seq, &last.Time, &last.Actor, &last.Action, &last.Target, &last.ClientIP, &last.Details,
				&last.PrevHash, &last.Hash)
	}); err != nil {
		t.Fatal(err)
	}
	last.Details = "forged"
	sqlExec(t, s, `UPDATE audit_log SET details = ?, hash = ? WHERE seq = ?`, last.Details, l.mac(last), verifyChunk)
	if st := check(t, l, s); st.Broken == nil || st.Broken.Seq != verifyChunk+1 ||
		st.Broken.Reason != "prev_hash does not match the previous entry" {
		t.Errorf("rehashed entry at a chunk boundary: %+v", st.Broken)
	}
}
