package main

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rarugitu/iam/internal/audit"
)

var keyLine = regexp.MustCompile(`^signing key ([A-Za-z0-9_-]{43}) published, signs from (\S+)\n$`)

// fingerprintOf is the master-key fingerprint audit witness lines carry
// for key (PRD §5.8).
func fingerprintOf(t *testing.T, key []byte) string {
	t.Helper()
	l, err := audit.New(key, slog.New(slog.NewJSONHandler(io.Discard, nil)), time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return l.Fingerprint()
}

// witnessFingerprints maps the seq of every audit witness line in a
// command's stderr to its master_key_fingerprint.
func witnessFingerprints(t *testing.T, stderr string) map[int64]string {
	t.Helper()
	out := map[int64]string{}
	for line := range strings.Lines(stderr) {
		var w struct {
			Msg string `json:"msg"`
			Seq int64  `json:"seq"`
			FP  string `json:"master_key_fingerprint"`
		}
		if json.Unmarshal([]byte(line), &w) != nil || w.Msg != "audit" {
			continue
		}
		out[w.Seq] = w.FP
	}
	return out
}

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
	first := e.run("keys", "rotate")
	e.rotated(first)
	old := e.kids()
	oldFP := fingerprintOf(t, e.key)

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
	// PRD §5.8 Re-keying: --emergency prints the new key's fingerprint
	// next to the anchor's last_seq, and entry N's witness line, written
	// under the old key, shows another one; the same fingerprint there
	// would mean the key wasn't replaced (restore a backup). A matching
	// last_hash only shows that nothing was removed from the end (M5.R2).
	newFP := fingerprintOf(t, newKey)
	if newFP == oldFP {
		t.Fatal("old and new master keys have the same fingerprint")
	}
	for _, wantHint := range []string{
		fmt.Sprintf("this master key's fingerprint is %s; find entry %d's witness line in the log pipeline: "+
			"if its master_key_fingerprint is also %s, the master key was not replaced and the database was changed outside iam: "+
			"restore a backup instead", newFP, before, newFP),
		fmt.Sprintf("entry %d's witness hash must equal the anchor's last_hash and no entry may come after %d, or entries were removed before this rotation", before, before),
		"a database writer without the master key can change their contents and keep their hashes",
		"trust one of them only after comparing it with its witness line",
	} {
		if !strings.Contains(r.stderr, wantHint) {
			t.Fatalf("stderr %q, want %q", r.stderr, wantHint)
		}
	}
	if got := witnessFingerprints(t, first.stderr); got[int64(before)] != oldFP {
		t.Fatalf("entry %d witnessed with fingerprint %q, want the old key's %s (all: %v)", before, got[int64(before)], oldFP, got)
	}
	got := witnessFingerprints(t, r.stderr)
	if len(got) != 3 {
		t.Fatalf("--emergency witnessed %v, want 3 entries", got)
	}
	for seq, fp := range got {
		if fp != newFP {
			t.Fatalf("--emergency witnessed entry %d with fingerprint %q, want %s", seq, fp, newFP)
		}
	}
	if strings.Contains(r.stderr, hex.EncodeToString(newKey)) || strings.Contains(r.stderr, base64.StdEncoding.EncodeToString(newKey)) {
		t.Fatal("master key in the output")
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

// useNewKey points the env's master-key file at a new key and returns it.
func (e *cliEnv) useNewKey() []byte {
	e.t.Helper()
	newKey := bytes.Repeat([]byte{7}, 32)
	keyFile := filepath.Join(e.t.TempDir(), "master.key")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(newKey)+"\n"), 0o600); err != nil {
		e.t.Fatal(err)
	}
	e.vars[envMasterKeyFile] = keyFile
	return newKey
}

// head returns the newest audit entry's seq and stored hash.
func (e *cliEnv) head() (int64, []byte) {
	e.t.Helper()
	var seq int64
	var hash []byte
	e.query([]any{&seq, &hash}, `SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1`)
	return seq, hash
}

// The CLI writers refuse, like iam serve, when the master key can't open
// the stored signing keys, and write no audit entry, so the newest entry
// is still the old key's when --emergency runs and the anchor goes on it
// (M5.R6; PRD §5.5, §5.8, §8).
func TestCLIWritersRefuseUndecryptableKeys(t *testing.T) {
	e := newCLIEnv(t)
	e.token(e.run("admin", "create", "alice"))
	e.rotated(e.run("keys", "rotate"))
	seq, hash := e.head()
	kids := e.kids()

	newKey := e.useNewKey()
	backupDir := t.TempDir()
	backupFile := filepath.Join(t.TempDir(), "copy.db")
	for _, args := range [][]string{
		{"backup", backupDir},
		{"backup", backupFile},
		{"admin", "reenroll", "alice"},
		{"admin", "create", "bob"},
	} {
		r := e.run(args...)
		if r.code != exitError || r.stdout != "" ||
			!strings.Contains(r.stderr, "signing keys can't be decrypted with this master key") ||
			!strings.Contains(r.stderr, "run `iam keys rotate --emergency`") {
			t.Fatalf("%v under a new master key: exit %d, stdout %q, stderr %q; want a refusal naming --emergency", args, r.code, r.stdout, r.stderr)
		}
		if strings.Contains(r.stderr, `"msg":"audit"`) {
			t.Fatalf("%v witnessed an audit entry: %q", args, r.stderr)
		}
		if strings.Contains(r.stderr, base64.StdEncoding.EncodeToString(newKey)) {
			t.Fatal("master key in the output")
		}
		if gotSeq, gotHash := e.head(); gotSeq != seq || !bytes.Equal(gotHash, hash) {
			t.Fatalf("%v moved the audit head to %d, want %d unchanged", args, gotSeq, seq)
		}
	}
	if ents, err := os.ReadDir(backupDir); err != nil || len(ents) != 0 {
		t.Fatalf("backup dir after the refusal: %v, %v; want empty", ents, err)
	}
	if _, err := os.Stat(backupFile); !os.IsNotExist(err) {
		t.Fatalf("backup file after the refusal: %v; want none", err)
	}
	if got := e.kids(); !slices.Equal(got, kids) {
		t.Fatalf("refusals changed the keys: %v, want %v", got, kids)
	}
	var bobs int
	if e.query([]any{&bobs}, `SELECT count(*) FROM users WHERE username = 'bob'`); bobs != 0 {
		t.Fatalf("admin create bob under a new master key left %d users", bobs)
	}

	// --emergency itself still runs and anchors on the old key's head.
	r := e.run("keys", "rotate", "--emergency")
	e.rotated(r)
	if want := fmt.Sprintf("appended audit.rekeyed: entries up to %d were written under a replaced master key", seq); !strings.Contains(r.stderr, want) {
		t.Fatalf("stderr %q, want %q", r.stderr, want)
	}
	e.key = newKey
	s, l := e.open()
	st, err := l.Check(t.Context(), s)
	s.Close()
	if err != nil || st.Broken != nil || st.Rekeyed != seq || st.First != seq+1 {
		t.Fatalf("Check under the new key = %+v (%v), %v; want verified from the anchor after %d", st, st.Broken, err, seq)
	}
	// Afterwards the writers run again under the new key.
	e.token(e.run("admin", "reenroll", "alice"))
	if r := e.run("backup", backupDir); r.code != exitOK {
		t.Fatalf("backup after --emergency: exit %d, stderr %q", r.code, r.stderr)
	}
	s, l = e.open()
	defer s.Close()
	if st, err := l.Check(t.Context(), s); err != nil || st.Broken != nil || st.Rekeyed != seq {
		t.Fatalf("Check after the writers ran = %+v (%v), %v; want verified", st, st.Broken, err)
	}
}

// With no signing key stored yet (iam serve never ran), there is nothing
// for the check to open, so commands run under a replaced master key and
// their entries verify; --emergency then appends no anchor but must still
// say the chain doesn't verify, name the entry and point at the runbook
// (M5.R1, M5.R6; PRD §5.8, §8).
func TestKeysEmergencyAfterCommandUnderNewKey(t *testing.T) {
	e := newCLIEnv(t)
	e.token(e.run("admin", "create", "alice"))
	if got := e.kids(); len(got) != 0 {
		t.Fatalf("signing keys %v before any serve or rotate", got)
	}

	newKey := e.useNewKey()
	e.token(e.run("admin", "create", "bob"))

	r := e.run("keys", "rotate", "--emergency")
	e.rotated(r)
	if slices.Contains(e.actions(), "cli audit.rekeyed") {
		t.Fatalf("anchor appended over entries that verify: %v", e.actions())
	}
	for _, want := range []string{
		"the newest entry verifies under this master key, so no audit.rekeyed entry appended, but an older one doesn't",
		"the master key was replaced before iam stored a signing key",
		"verification fails at entry 1 (hash does not match the entry)",
		`see "Lost master key" in docs/runbooks.md`,
	} {
		if !strings.Contains(r.stderr, want) {
			t.Fatalf("stderr %q, want %q", r.stderr, want)
		}
	}
	if strings.Contains(r.stderr, "daily iam backup") {
		t.Fatalf("stderr %q still names the backup, which now refuses", r.stderr)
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
