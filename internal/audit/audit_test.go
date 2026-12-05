package audit

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rarugitu/iam/internal/store"
)

const subA = "0193a1b2-0000-7000-8000-00000000000a"

var (
	masterKey = bytes.Repeat([]byte{0x42}, 32)
	otherKey  = bytes.Repeat([]byte{0x43}, 32)
	t0        = time.Unix(1_800_000_000, 0)
)

func fixedClock() time.Time { return t0 }

func openStore(t *testing.T, path string) *store.Store {
	t.Helper()
	s, err := store.Open(t.Context(), path)
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func newLog(t *testing.T, key []byte, w *bytes.Buffer) *Log {
	t.Helper()
	if w == nil {
		w = new(bytes.Buffer)
	}
	l, err := New(key, slog.New(slog.NewJSONHandler(w, nil)), fixedClock)
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	return l
}

func appendOne(t *testing.T, l *Log, s *store.Store, ev Event) Entry {
	t.Helper()
	var e Entry
	err := l.Write(t.Context(), s, func(tx *Tx) error {
		var err error
		e, err = tx.Append(t.Context(), ev)
		return err
	})
	if err != nil {
		t.Fatalf("append %+v: %v", ev, err)
	}
	return e
}

// seed appends n entries with distinct fields.
func seed(t *testing.T, l *Log, s *store.Store, n int) []Entry {
	t.Helper()
	var es []Entry
	for i := range n {
		es = append(es, appendOne(t, l, s, Event{
			Actor: ActorCLI, Action: "user.created", Target: subA,
			ClientIP: "10.0.0.1:443", Details: string(rune('a' + i)),
		}))
	}
	return es
}

func sqlExec(t *testing.T, s *store.Store, query string, args ...any) {
	t.Helper()
	err := s.Write(t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(t.Context(), query, args...)
		return err
	})
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
}

func rowCount(t *testing.T, s *store.Store) int {
	t.Helper()
	var n int
	err := s.Read(t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(t.Context(), `SELECT count(*) FROM audit_log`).Scan(&n)
	})
	if err != nil {
		t.Fatal(err)
	}
	return n
}

func wantChainError(t *testing.T, err error, seq int64) {
	t.Helper()
	var ce *ChainError
	if !errors.As(err, &ce) {
		t.Fatalf("Verify error = %v, want *ChainError at %d", err, seq)
	}
	if ce.Seq != seq {
		t.Errorf("ChainError.Seq = %d (%s), want %d", ce.Seq, ce.Reason, seq)
	}
	checkCode(t, ce)
}

func TestNewRejectsBadInput(t *testing.T) {
	logger := slog.New(slog.NewJSONHandler(new(bytes.Buffer), nil))
	for _, tc := range []struct {
		name   string
		key    []byte
		logger *slog.Logger
		now    func() time.Time
	}{
		{"nil key", nil, logger, fixedClock},
		{"short key", make([]byte, 31), logger, fixedClock},
		{"long key", make([]byte, 33), logger, fixedClock},
		{"nil logger", masterKey, nil, fixedClock},
		{"nil clock", masterKey, logger, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := New(tc.key, tc.logger, tc.now); err == nil {
				t.Error("New succeeded")
			}
		})
	}
}

// The HMAC key is derived, not the master key itself (PRD §5.8, §6).
func TestKeyIsDerived(t *testing.T) {
	l := newLog(t, masterKey, nil)
	if len(l.key) != 32 || bytes.Equal(l.key, masterKey) {
		t.Errorf("HMAC key must be a 32-byte HKDF output distinct from the master key")
	}
	if bytes.Equal(l.key, newLog(t, otherKey, nil).key) {
		t.Error("different master keys derived the same HMAC key")
	}
}

// The master-key fingerprint on witness lines (PRD §5.8 Witness, Re-keying)
// is stable for a key, differs between keys, and is derived under its own
// HKDF label, so it is neither the master key nor the HMAC key. HKDF-Expand
// under one label gives prefixes of the same stream, so a fingerprint that
// isn't the HMAC key's first 16 bytes comes from a different label; the
// sealing-key side is checked in internal/keys (TestFingerprintIsNotKEK).
func TestFingerprint(t *testing.T) {
	l := newLog(t, masterKey, nil)
	fp := l.Fingerprint()
	// The label is fixed: changing it would make old witness lines
	// incomparable with a new binary's output.
	raw, err := hkdf.Key(sha256.New, masterKey, nil, "iam master-key fingerprint v1", 16)
	if err != nil {
		t.Fatal(err)
	}
	if fp != hex.EncodeToString(raw) {
		t.Fatalf("Fingerprint = %s, want HKDF(master key, \"iam master-key fingerprint v1\")[:16] = %x", fp, raw)
	}
	if again := newLog(t, masterKey, nil).Fingerprint(); again != fp {
		t.Errorf("fingerprint not stable: %s then %s", fp, again)
	}
	if other := newLog(t, otherKey, nil).Fingerprint(); other == fp {
		t.Error("different master keys have the same fingerprint")
	}
	for name, secret := range map[string][]byte{"master key": masterKey, "HMAC key": l.key} {
		if strings.Contains(hex.EncodeToString(secret), fp) {
			t.Errorf("fingerprint %s is part of the %s", fp, name)
		}
	}
	if fingerprintInfo == hkdfInfo {
		t.Error("fingerprint and HMAC key share an HKDF label")
	}
}

func TestChainContinuity(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	l := newLog(t, masterKey, nil)
	es := seed(t, l, s, 4)
	for i, e := range es {
		if e.Seq != int64(i+1) {
			t.Errorf("entry %d: seq = %d", i, e.Seq)
		}
		if e.Time != t0.Unix() {
			t.Errorf("entry %d: time = %d, want %d", i, e.Time, t0.Unix())
		}
		if len(e.Hash) != 32 {
			t.Errorf("entry %d: hash length %d", i, len(e.Hash))
		}
		wantPrev := make([]byte, 32)
		if i > 0 {
			wantPrev = es[i-1].Hash
		}
		if !bytes.Equal(e.PrevHash, wantPrev) {
			t.Errorf("entry %d: prev_hash does not link to the previous entry", i)
		}
	}
	for _, r := range [][2]int64{{1, 4}, {1, 1}, {2, 4}, {4, 4}} {
		if err := l.Verify(t.Context(), s, r[0], r[1]); err != nil {
			t.Errorf("Verify(%d, %d): %v", r[0], r[1], err)
		}
	}
}

// Several appends in one transaction chain to each other.
func TestAppendManyInOneTx(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	var buf bytes.Buffer
	l := newLog(t, masterKey, &buf)
	seed(t, l, s, 1)
	err := l.Write(t.Context(), s, func(tx *Tx) error {
		for _, a := range []string{"user.disabled", "session.ended"} {
			if _, err := tx.Append(t.Context(), Event{Actor: subA, Action: a}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Verify(t.Context(), s, 1, 3); err != nil {
		t.Errorf("Verify: %v", err)
	}
	if got := witness(t, &buf); len(got) != 3 || got[1]["action"] != "user.disabled" || got[2]["action"] != "session.ended" {
		t.Errorf("witness order = %v", got)
	}
}

func witness(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	dec := json.NewDecoder(bytes.NewReader(buf.Bytes()))
	for dec.More() {
		var m map[string]any
		if err := dec.Decode(&m); err != nil {
			t.Fatalf("slog output is not JSON: %v", err)
		}
		out = append(out, m)
	}
	return out
}

// Every committed entry goes to slog with its hash (PRD §5.8 witness).
func TestWitnessEmitted(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	var buf bytes.Buffer
	l := newLog(t, masterKey, &buf)
	e := appendOne(t, l, s, Event{Actor: subA, Action: "login.succeeded", ClientIP: "10.0.0.9:5555", Details: "passkey 3"})

	got := witness(t, &buf)
	if len(got) != 1 {
		t.Fatalf("witness records = %d, want 1", len(got))
	}
	r := got[0]
	want := map[string]any{
		"msg": "audit", "seq": float64(1), "time": float64(t0.Unix()), "actor": subA,
		"action": "login.succeeded", "target": "", "client_ip": "10.0.0.9:5555", "details": "passkey 3",
		"prev_hash": hex.EncodeToString(make([]byte, 32)), "hash": hex.EncodeToString(e.Hash),
		"master_key_fingerprint": l.Fingerprint(),
	}
	for k, v := range want {
		if r[k] != v {
			t.Errorf("witness %s = %v, want %v", k, r[k], v)
		}
	}
}

// A rolled-back transaction leaves no row and no witness record, and the
// next entry reuses the sequence number.
func TestRollbackAppendsNothing(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	var buf bytes.Buffer
	l := newLog(t, masterKey, &buf)
	boom := errors.New("boom")
	err := l.Write(t.Context(), s, func(tx *Tx) error {
		if _, err := tx.Append(t.Context(), Event{Actor: ActorCLI, Action: "user.created"}); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("Write error = %v, want %v", err, boom)
	}
	if n := rowCount(t, s); n != 0 {
		t.Errorf("rows after rollback = %d", n)
	}
	if buf.Len() != 0 {
		t.Errorf("witness emitted for a rolled-back entry: %s", buf.String())
	}
	if e := appendOne(t, l, s, Event{Actor: ActorSystem, Action: "key.rotated"}); e.Seq != 1 {
		t.Errorf("seq after rollback = %d, want 1", e.Seq)
	}
}

func TestAppendRejectsBadEvent(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	var buf bytes.Buffer
	l := newLog(t, masterKey, &buf)
	for _, tc := range []struct {
		name string
		ev   Event
	}{
		{"empty action", Event{Actor: ActorCLI}},
		{"empty actor", Event{Action: "user.created"}},
		{"unknown actor", Event{Actor: "admin", Action: "user.created"}},
		{"uppercase cli", Event{Actor: "CLI", Action: "user.created"}},
		{"uppercase sub", Event{Actor: "0193A1B2-0000-7000-8000-00000000000A", Action: "user.created"}},
		{"sub without dashes", Event{Actor: "0193a1b2000070008000 00000000000a", Action: "user.created"}},
		{"braced sub", Event{Actor: "{" + subA + "}", Action: "user.created"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := l.Write(t.Context(), s, func(tx *Tx) error {
				_, err := tx.Append(t.Context(), tc.ev)
				return err
			})
			if err == nil {
				t.Error("Append succeeded")
			}
		})
	}
	if n := rowCount(t, s); n != 0 {
		t.Errorf("rows = %d, want 0", n)
	}
	if buf.Len() != 0 {
		t.Errorf("witness emitted for rejected events: %s", buf.String())
	}
}

// Any change to a stored entry is caught at that entry.
func TestVerifyDetectsTampering(t *testing.T) {
	for _, tc := range []struct {
		name  string
		query string
		arg   any
	}{
		{"time", `UPDATE audit_log SET time = time + 1 WHERE seq = 2`, nil},
		{"actor", `UPDATE audit_log SET actor = ? WHERE seq = 2`, subA},
		{"action", `UPDATE audit_log SET action = 'user.deleted' WHERE seq = 2`, nil},
		{"target", `UPDATE audit_log SET target = '' WHERE seq = 2`, nil},
		{"client ip", `UPDATE audit_log SET client_ip = '10.0.0.2:443' WHERE seq = 2`, nil},
		{"details", `UPDATE audit_log SET details = 'x' WHERE seq = 2`, nil},
		// Shifting bytes between fields keeps the concatenation equal; the
		// length prefixes must still catch it.
		{"field boundary", `UPDATE audit_log SET client_ip = substr(client_ip, 1, length(client_ip) - 1),
			details = substr(client_ip, -1) || details WHERE seq = 2`, nil},
		{"hash", `UPDATE audit_log SET hash = ? WHERE seq = 2`, make([]byte, 32)},
		{"prev_hash", `UPDATE audit_log SET prev_hash = ? WHERE seq = 2`, make([]byte, 32)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
			l := newLog(t, masterKey, nil)
			seed(t, l, s, 3)
			if tc.arg != nil {
				sqlExec(t, s, tc.query, tc.arg)
			} else {
				sqlExec(t, s, tc.query)
			}
			wantChainError(t, l.Verify(t.Context(), s, 1, 3), 2)
			if err := l.Verify(t.Context(), s, 1, 1); err != nil {
				t.Errorf("Verify(1, 1) before the tampered entry: %v", err)
			}
		})
	}
}

// Recomputing a tampered entry's hash moves the break to the next entry.
func TestVerifyDetectsRehashedEntry(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	l := newLog(t, masterKey, nil)
	es := seed(t, l, s, 3)
	forged := es[1]
	forged.Details = "forged"
	forged.Hash = newLog(t, otherKey, nil).mac(forged) // without the master key
	sqlExec(t, s, `UPDATE audit_log SET details = ?, hash = ? WHERE seq = 2`, forged.Details, forged.Hash)
	wantChainError(t, l.Verify(t.Context(), s, 1, 3), 2)

	forged.Hash = l.mac(forged) // with the master key: only the link to 3 breaks
	sqlExec(t, s, `UPDATE audit_log SET hash = ? WHERE seq = 2`, forged.Hash)
	wantChainError(t, l.Verify(t.Context(), s, 1, 3), 3)
}

func TestVerifyDetectsDeletedMiddleEntry(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	l := newLog(t, masterKey, nil)
	seed(t, l, s, 4)
	sqlExec(t, s, `DELETE FROM audit_log WHERE seq = 2`)
	wantChainError(t, l.Verify(t.Context(), s, 1, 4), 2)

	// Closing the gap by renumbering still breaks the chain at the moved entry.
	sqlExec(t, s, `UPDATE audit_log SET seq = seq - 1 WHERE seq > 2`)
	wantChainError(t, l.Verify(t.Context(), s, 1, 3), 2)
}

func TestVerifyDetectsDeletedFirstEntry(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	l := newLog(t, masterKey, nil)
	seed(t, l, s, 3)
	sqlExec(t, s, `DELETE FROM audit_log WHERE seq = 1`)
	wantChainError(t, l.Verify(t.Context(), s, 1, 3), 1)
	// A range anchored on the deleted entry can't be checked either.
	wantChainError(t, l.Verify(t.Context(), s, 2, 3), 1)
}

// Asking for entries past the head reports the first missing one.
func TestVerifyMissingTail(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	l := newLog(t, masterKey, nil)
	seed(t, l, s, 2)
	wantChainError(t, l.Verify(t.Context(), s, 1, 3), 3)
	wantChainError(t, l.Verify(t.Context(), s, 5, 6), 4)
}

func TestVerifyWrongMasterKey(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	seed(t, newLog(t, masterKey, nil), s, 2)
	wantChainError(t, newLog(t, otherKey, nil).Verify(t.Context(), s, 1, 2), 1)
}

func TestVerifyInvalidRange(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	l := newLog(t, masterKey, nil)
	seed(t, l, s, 2)
	for _, r := range [][2]int64{{0, 1}, {-1, 2}, {2, 1}} {
		err := l.Verify(t.Context(), s, r[0], r[1])
		var ce *ChainError
		if err == nil || errors.As(err, &ce) {
			t.Errorf("Verify(%d, %d) = %v, want a range error", r[0], r[1], err)
		}
	}
}

// Two processes (server and CLI, PRD §7) appending to the same file at once
// never fork the chain: every entry gets its own seq and links to the one
// before it.
func TestConcurrentWritersNeverFork(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iam.db")
	stores := []*store.Store{openStore(t, path), openStore(t, path)}
	logs := []*Log{newLog(t, masterKey, nil), newLog(t, masterKey, nil)}
	ctx := context.Background()
	const perWriter = 40
	const goroutinesPerStore = 2

	var wg sync.WaitGroup
	errs := make(chan error, len(stores)*goroutinesPerStore*perWriter)
	for i, s := range stores {
		for range goroutinesPerStore {
			wg.Go(func() {
				for range perWriter {
					errs <- logs[i].Write(ctx, s, func(tx *Tx) error {
						_, err := tx.Append(ctx, Event{Actor: ActorCLI, Action: "user.created"})
						return err
					})
				}
			})
		}
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("append: %v", err)
		}
	}
	total := int64(len(stores) * goroutinesPerStore * perWriter)
	if n := rowCount(t, stores[0]); int64(n) != total {
		t.Fatalf("rows = %d, want %d", n, total)
	}
	if err := logs[1].Verify(ctx, stores[0], 1, total); err != nil {
		t.Errorf("Verify after concurrent appends: %v", err)
	}
}
