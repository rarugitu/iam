package main

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

var keyLine = regexp.MustCompile(`^signing key ([A-Za-z0-9_-]{43}) published, signs from (\S+)\n$`)

// rotated parses a successful `keys rotate` and returns the kid and when
// it signs from.
func (e *cliEnv) rotated(r result) (string, time.Time) {
	e.t.Helper()
	if r.code != exitOK {
		e.t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
	m := keyLine.FindStringSubmatch(r.stdout)
	if m == nil {
		e.t.Fatalf("stdout = %q", r.stdout)
	}
	at, err := time.Parse(time.RFC3339, m[2])
	if err != nil {
		e.t.Fatal(err)
	}
	return m[1], at
}

// kids lists the stored signing keys, oldest signs_from first.
func (e *cliEnv) kids() []string {
	e.t.Helper()
	s, _ := e.open()
	defer s.Close()
	var out []string
	if err := s.Read(e.t.Context(), func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(e.t.Context(), `SELECT kid FROM signing_keys ORDER BY signs_from`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var kid string
			if err := rows.Scan(&kid); err != nil {
				return err
			}
			out = append(out, kid)
		}
		return rows.Err()
	}); err != nil {
		e.t.Fatal(err)
	}
	return out
}

// `iam keys rotate [--emergency]` (PRD §5.5, §8), audited as cli.
func TestKeysRotate(t *testing.T) {
	e := newCLIEnv(t)
	delete(e.vars, envIssuer) // not needed by keys rotate

	// Empty database: the first key signs at once.
	first, at := e.rotated(e.run("keys", "rotate"))
	if d := time.Since(at); d < -time.Second || d > time.Minute {
		t.Fatalf("first key signs from %s, want now", at)
	}
	next, at := e.rotated(e.run("keys", "rotate"))
	if d := time.Until(at); d < 24*time.Hour-time.Minute || d > 24*time.Hour {
		t.Fatalf("next key signs from %s, want 24 h from now", at)
	}
	if got := e.kids(); !slices.Equal(got, []string{first, next}) {
		t.Fatalf("kids = %v, want %v", got, []string{first, next})
	}

	// A pending rotation: refused, nothing written.
	entries := e.verify()
	r := e.run("keys", "rotate")
	if r.code != exitError || !strings.Contains(r.stderr, "already pending") || !strings.Contains(r.stderr, next) {
		t.Fatalf("rotate while pending: exit %d, stderr %q", r.code, r.stderr)
	}
	if e.verify() != entries || len(e.kids()) != 2 {
		t.Fatal("refused rotation wrote to the database")
	}

	// --emergency replaces both with one key that signs now.
	r = e.run("keys", "rotate", "--emergency")
	kid, at := e.rotated(r)
	if d := time.Since(at); d < -time.Second || d > time.Minute {
		t.Fatalf("emergency key signs from %s, want now", at)
	}
	if !strings.Contains(r.stderr, "removed 2 signing keys") {
		t.Fatalf("stderr %q does not report the removed keys", r.stderr)
	}
	if got := e.kids(); !slices.Equal(got, []string{kid}) {
		t.Fatalf("kids = %v, want only %s", got, kid)
	}
	want := []string{"cli key.created", "cli key.created", "cli key.deleted", "cli key.deleted", "cli key.created"}
	if got := e.actions(); !slices.Equal(got, want) {
		t.Fatalf("audit = %v, want %v", got, want)
	}
	e.verify()
}

// A replaced master key: serve and keys rotate refuse and name
// --emergency; --emergency recovers (PRD §5.5).
func TestKeysWrongMasterKey(t *testing.T) {
	e := newCLIEnv(t)
	e.rotated(e.run("keys", "rotate"))
	old := e.kids()

	newKey := bytes.Repeat([]byte{7}, 32)
	keyFile := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(newKey)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.vars[envMasterKeyFile] = keyFile
	dir := t.TempDir()
	certFile, tlsKey := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writeTestCert(t, certFile, tlsKey)
	e.vars[envListen] = freePort(t)
	e.vars[envTLSCert] = certFile
	e.vars[envTLSKey] = tlsKey

	for _, args := range [][]string{{"serve"}, {"keys", "rotate"}} {
		r := e.run(args...)
		if r.code != exitError || !strings.Contains(r.stderr, "iam keys rotate --emergency") {
			t.Fatalf("%v with a new master key: exit %d, stderr %q; want a refusal naming --emergency", args, r.code, r.stderr)
		}
		if strings.Contains(r.stderr, base64.StdEncoding.EncodeToString(newKey)) {
			t.Fatal("master key in the output")
		}
	}
	if got := e.kids(); !slices.Equal(got, old) {
		t.Fatalf("refusals changed the keys: %v, want %v", got, old)
	}

	before := len(e.actions())
	r := e.run("keys", "rotate", "--emergency")
	kid, _ := e.rotated(r)
	if got := e.kids(); !slices.Equal(got, []string{kid}) {
		t.Fatalf("after --emergency: kids %v, want only %s", got, kid)
	}
	// PRD §5.8, §8: no entry verifies under the new key, so the rotation
	// first appends an audit.rekeyed anchor, in the same transaction.
	wantMsg := fmt.Sprintf("appended audit.rekeyed: entries up to %d were written under a replaced master key", before)
	if !strings.Contains(r.stderr, wantMsg) {
		t.Fatalf("stderr %q, want %q", r.stderr, wantMsg)
	}
	// The database alone can't tell a replaced key from a log whose every
	// entry and signing key were changed, so the operator is told how to
	// check the anchor against the witness (M5.99 security review), and
	// that a match only shows nothing was removed from the end (M5.R2).
	for _, wantHint := range []string{
		fmt.Sprintf("the hash of entry %d must equal its last_hash and no entry may come after %d, or entries were removed before this rotation", before, before),
		fmt.Sprintf("a match doesn't show that entries up to %d are unchanged", before),
		"can change their contents and keep their hashes, and this anchor then labels the change as a key replacement",
		"trust one of them only after comparing it with its witness line",
	} {
		if !strings.Contains(r.stderr, wantHint) {
			t.Fatalf("stderr %q, want %q", r.stderr, wantHint)
		}
	}
	if got := e.actions()[before:]; !slices.Equal(got, []string{"cli audit.rekeyed", "cli key.deleted", "cli key.created"}) {
		t.Fatalf("audit after --emergency: %v", got)
	}
	e.key = newKey
	s, l := e.open()
	defer s.Close()
	st, err := l.Check(t.Context(), s)
	if err != nil || st.Broken != nil || st.First != int64(before)+1 || st.Rekeyed != int64(before) {
		t.Fatalf("Check under the new key = %+v (%v), %v; want verified from the anchor", st, st.Broken, err)
	}
	// The new master key now opens the stored key: a normal rotation works.
	e.rotated(e.run("keys", "rotate"))
	// Another emergency rotation under the same key appends no anchor.
	r = e.run("keys", "rotate", "--emergency")
	e.rotated(r)
	if strings.Contains(r.stderr, "audit log:") || slices.Contains(e.actions()[before+1:], "cli audit.rekeyed") {
		t.Fatalf("second --emergency under the same key: stderr %q, audit %v", r.stderr, e.actions())
	}
}

// A command run under a new master key before --emergency (the daily
// backup while the server crash-loops) leaves a newest entry that
// verifies, so no anchor is appended; --emergency must still say that the
// chain doesn't verify, name the entry and point at the runbook (M5.R1;
// PRD §5.8, §8).
func TestKeysEmergencyAfterCommandUnderNewKey(t *testing.T) {
	e := newCLIEnv(t)
	e.token(e.run("admin", "create", "alice"))
	e.rotated(e.run("keys", "rotate"))

	newKey := bytes.Repeat([]byte{7}, 32)
	keyFile := filepath.Join(t.TempDir(), "master.key")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(newKey)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e.vars[envMasterKeyFile] = keyFile
	if r := e.run("backup", filepath.Join(t.TempDir(), "copy.db")); r.code != exitOK {
		t.Fatalf("backup under the new key: exit %d, stderr %q", r.code, r.stderr)
	}

	r := e.run("keys", "rotate", "--emergency")
	e.rotated(r)
	if slices.Contains(e.actions(), "cli audit.rekeyed") {
		t.Fatalf("anchor appended over entries that verify: %v", e.actions())
	}
	for _, want := range []string{
		"the newest entry verifies under this master key, so no audit.rekeyed entry appended, but an older one doesn't",
		"such as the daily iam backup",
		"verification fails at entry 1 (hash does not match the entry)",
		`see "Lost master key" in docs/runbooks.md`,
	} {
		if !strings.Contains(r.stderr, want) {
			t.Fatalf("stderr %q, want %q", r.stderr, want)
		}
	}
	e.key = newKey
	s, l := e.open()
	defer s.Close()
	if st, err := l.Check(t.Context(), s); err != nil || st.Broken == nil || st.Broken.Seq != 1 || st.Rekeyed != 0 {
		t.Fatalf("Check = %+v, %v; want entry 1 broken, no anchor", st, err)
	}
}

// A changed newest entry is not a re-keying: --emergency still rotates but
// appends no anchor and says why, so verification keeps reporting it.
func TestKeysEmergencyChangedLog(t *testing.T) {
	e := newCLIEnv(t)
	e.rotated(e.run("keys", "rotate"))
	e.rotated(e.run("keys", "rotate"))
	n := len(e.actions())
	e.exec(`UPDATE audit_log SET details = 'x' WHERE seq = ?`, n)
	r := e.run("keys", "rotate", "--emergency")
	e.rotated(r)
	want := fmt.Sprintf("the newest entry doesn't verify under this master key but entry %d does", n-1)
	if !strings.Contains(r.stderr, want) {
		t.Fatalf("stderr %q, want %q", r.stderr, want)
	}
	if want := fmt.Sprintf("verification fails at entry %d (hash does not match the entry)", n); !strings.Contains(r.stderr, want) {
		t.Fatalf("stderr %q, want %q", r.stderr, want)
	}
	if slices.Contains(e.actions(), "cli audit.rekeyed") {
		t.Fatal("anchor appended over a changed entry")
	}
	s, l := e.open()
	defer s.Close()
	if st, err := l.Check(t.Context(), s); err != nil || st.Broken == nil || st.Broken.Seq != int64(n) {
		t.Fatalf("Check = %+v, %v; want entry %d broken", st, err, n)
	}
}

// Every entry changed while the signing keys still open with the master
// key: not a replacement, so --emergency (say, for a leaked signing key)
// appends no anchor that would hide the change (PRD §5.8).
func TestKeysEmergencyEveryEntryChanged(t *testing.T) {
	e := newCLIEnv(t)
	e.rotated(e.run("keys", "rotate"))
	e.rotated(e.run("keys", "rotate"))
	e.exec(`UPDATE audit_log SET hash = zeroblob(32)`)
	r := e.run("keys", "rotate", "--emergency")
	e.rotated(r)
	if !strings.Contains(r.stderr, "but the signing keys open with it, so it wasn't replaced") ||
		!strings.Contains(r.stderr, "verification fails at entry 1 (") {
		t.Fatalf("stderr %q", r.stderr)
	}
	if slices.Contains(e.actions(), "cli audit.rekeyed") {
		t.Fatal("anchor appended over a log changed under an unchanged key")
	}
	s, l := e.open()
	defer s.Close()
	if st, err := l.Check(t.Context(), s); err != nil || st.Broken == nil || st.Broken.Seq != 1 {
		t.Fatalf("Check = %+v, %v; want entry 1 broken", st, err)
	}
}
