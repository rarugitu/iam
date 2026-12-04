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

func TestCheck(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	l := newLog(t, masterKey, nil)
	if st := check(t, l, s); st.Head != 0 || st.HeadHash != nil || st.Broken != nil {
		t.Errorf("empty log: %+v", st)
	}
	es := seed(t, l, s, 4)
	if st := check(t, l, s); st.Head != 4 || !bytes.Equal(st.HeadHash, es[3].Hash) || st.Broken != nil {
		t.Errorf("intact log: %+v", st)
	}
	// Another master key can't verify anything.
	if st := check(t, newLog(t, otherKey, nil), s); st.Broken == nil || st.Broken.Seq != 1 {
		t.Errorf("other key: %+v", st)
	}
	sqlExec(t, s, `UPDATE audit_log SET details = 'x' WHERE seq = 2`)
	if st := check(t, l, s); st.Head != 4 || st.Broken == nil || st.Broken.Seq != 2 ||
		st.Broken.Reason != "hash does not match the entry" {
		t.Errorf("tampered entry: %+v", st.Broken)
	}
	sqlExec(t, s, `DELETE FROM audit_log WHERE seq = 2`)
	if st := check(t, l, s); st.Broken == nil || st.Broken.Seq != 2 || st.Broken.Reason != "missing" {
		t.Errorf("deleted entry: %+v", st.Broken)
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
