package main

import (
	"bytes"
	"database/sql"
	"encoding/base64"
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

	kid, _ := e.rotated(e.run("keys", "rotate", "--emergency"))
	if got := e.kids(); !slices.Equal(got, []string{kid}) {
		t.Fatalf("after --emergency: kids %v, want only %s", got, kid)
	}
	// The new master key now opens the stored key: a normal rotation works.
	e.rotated(e.run("keys", "rotate"))
}
