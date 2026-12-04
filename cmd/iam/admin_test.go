package main

import (
	"bytes"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/authn"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/store"
)

const testIssuer = "https://iam.test:8443"

var linkLine = regexp.MustCompile(`^` + regexp.QuoteMeta(testIssuer) + `/enroll#([A-Za-z0-9_-]{43})\n$`)

// cliEnv is a temp database and master key, as the admin commands see them.
type cliEnv struct {
	t      *testing.T
	vars   map[string]string
	dbPath string
	key    []byte
	now    func() time.Time // time.Now unless a test sets it
}

func newCLIEnv(t *testing.T) *cliEnv {
	t.Helper()
	dir := t.TempDir()
	key := bytes.Repeat([]byte{9}, 32)
	keyFile := filepath.Join(dir, "master.key")
	if err := os.WriteFile(keyFile, []byte(base64.StdEncoding.EncodeToString(key)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "iam.db")
	return &cliEnv{t: t, dbPath: dbPath, key: key, now: time.Now, vars: map[string]string{
		envIssuer:        testIssuer,
		envDB:            dbPath,
		envMasterKeyFile: keyFile,
	}}
}

type result struct {
	code           int
	stdout, stderr string
}

func (e *cliEnv) run(args ...string) result {
	var stdout, stderr bytes.Buffer
	code := run(e.t.Context(), args, func(k string) string { return e.vars[k] }, e.now, &stdout, &stderr)
	return result{code, stdout.String(), stderr.String()}
}

// token returns the link token from a successful command's stdout.
func (e *cliEnv) token(r result) string {
	e.t.Helper()
	if r.code != exitOK {
		e.t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
	m := linkLine.FindStringSubmatch(r.stdout)
	if m == nil {
		e.t.Fatalf("stdout = %q, want exactly %s/enroll#<43-char token>", r.stdout, testIssuer)
	}
	if strings.Contains(r.stderr, m[1]) {
		e.t.Fatal("the link token appears on stderr (logs)")
	}
	return m[1]
}

// open opens the database as a separate process would; the caller closes it.
func (e *cliEnv) open() (*store.Store, *audit.Log) {
	e.t.Helper()
	s, err := store.Open(e.t.Context(), e.dbPath)
	if err != nil {
		e.t.Fatal(err)
	}
	l, err := audit.New(e.key, slog.New(slog.NewJSONHandler(io.Discard, nil)), time.Now)
	if err != nil {
		e.t.Fatal(err)
	}
	return s, l
}

func (e *cliEnv) query(dest []any, q string, args ...any) {
	e.t.Helper()
	s, _ := e.open()
	defer s.Close()
	if err := s.Read(e.t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(e.t.Context(), q, args...).Scan(dest...)
	}); err != nil {
		e.t.Fatalf("%s: %v", q, err)
	}
}

func (e *cliEnv) exec(q string, args ...any) {
	e.t.Helper()
	s, _ := e.open()
	defer s.Close()
	if err := s.Write(e.t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(e.t.Context(), q, args...)
		return err
	}); err != nil {
		e.t.Fatalf("%s: %v", q, err)
	}
}

// actions lists "actor action" for every audit entry, in order.
func (e *cliEnv) actions() []string {
	e.t.Helper()
	s, _ := e.open()
	defer s.Close()
	var out []string
	if err := s.Read(e.t.Context(), func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(e.t.Context(), `SELECT actor, action FROM audit_log ORDER BY seq`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var actor, action string
			if err := rows.Scan(&actor, &action); err != nil {
				return err
			}
			out = append(out, actor+" "+action)
		}
		return rows.Err()
	}); err != nil {
		e.t.Fatal(err)
	}
	return out
}

func (e *cliEnv) verify() int64 {
	e.t.Helper()
	var n int64
	e.query([]any{&n}, `SELECT count(*) FROM audit_log`)
	s, l := e.open()
	defer s.Close()
	if n > 0 {
		if err := l.Verify(e.t.Context(), s, 1, n); err != nil {
			e.t.Fatalf("audit chain: %v", err)
		}
	}
	return n
}

// consume redeems token the way enrollment will (M1.13) and returns the link.
func (e *cliEnv) consume(token string) (authn.Link, error) {
	s, l := e.open()
	defer s.Close()
	var link authn.Link
	err := l.Write(e.t.Context(), s, func(tx *audit.Tx) (err error) {
		link, err = authn.ConsumeLink(e.t.Context(), tx, time.Now(), token)
		return err
	})
	return link, err
}

func (e *cliEnv) user(username string) (status string, admin bool) {
	e.t.Helper()
	e.query([]any{&status, &admin}, `
		SELECT u.status, EXISTS (
			SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
			WHERE ur.user_sub = u.sub AND r.client_id = ? AND r.name = ?)
		FROM users u WHERE u.username = ?`, rbac.IAMClient, rbac.AdminRole, username)
	return status, admin
}

func (e *cliEnv) link(username string) (kind string, ttl time.Duration) {
	e.t.Helper()
	var expires int64
	e.query([]any{&kind, &expires}, `
		SELECT i.kind, i.expires_at FROM invites i JOIN users u ON u.sub = i.user_sub
		WHERE u.username = ?`, username)
	return kind, time.Until(time.Unix(expires, 0))
}

func near(got, want time.Duration) bool {
	return got > want-time.Minute && got <= want
}

func TestAdminCreate(t *testing.T) {
	e := newCLIEnv(t)
	r := e.run("admin", "create", "alice")
	token := e.token(r)
	if !strings.Contains(r.stderr, "enrollment link for alice") {
		t.Errorf("stderr = %q, want the link described", r.stderr)
	}
	if !strings.Contains(r.stderr, `"msg":"audit"`) {
		t.Errorf("stderr = %q, want the slog audit witness", r.stderr)
	}
	if status, admin := e.user("alice"); status != rbac.StatusInvited || !admin {
		t.Errorf("alice: status %q admin %v, want invited admin", status, admin)
	}
	if kind, ttl := e.link("alice"); kind != authn.LinkEnroll || !near(ttl, authn.EnrollLinkTTL) {
		t.Errorf("link: %s valid for %v, want enroll for 24 h", kind, ttl)
	}
	want := []string{"cli user.created", "cli role.granted", "cli link.issued"}
	if got := e.actions(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("audit = %q, want %q", got, want)
	}
	e.verify()
	// The printed token is the one stored: it redeems as alice's enrollment.
	link, err := e.consume(token)
	if err != nil || link.Username != "alice" || link.Kind != authn.LinkEnroll {
		t.Errorf("consume printed token = %+v, %v; want alice enroll", link, err)
	}
}

func TestAdminCreateRefused(t *testing.T) {
	e := newCLIEnv(t)
	first := e.token(e.run("admin", "create", "alice"))
	entries := e.verify()

	tests := []struct {
		name   string
		args   []string
		stderr string
	}{
		{"username taken", []string{"admin", "create", "alice"}, "username is taken"},
		{"uppercase", []string{"admin", "create", "Alice"}, "username must be"},
		{"too long", []string{"admin", "create", strings.Repeat("a", 65)}, "username must be"},
		{"slash", []string{"admin", "create", "a/b"}, "username must be"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			r := e.run(tt.args...)
			if r.code != exitError || r.stdout != "" || !strings.Contains(r.stderr, tt.stderr) {
				t.Errorf("got exit %d stdout %q stderr %q; want exit 1, no stdout, %q", r.code, r.stdout, r.stderr, tt.stderr)
			}
		})
	}
	if n := e.verify(); n != entries {
		t.Errorf("audit entries = %d, want %d (refusals change nothing)", n, entries)
	}
	// The refused duplicate didn't revoke alice's link.
	if _, err := e.consume(first); err != nil {
		t.Errorf("alice's link after refused duplicate: %v", err)
	}
}

func TestAdminConfigErrors(t *testing.T) {
	for _, name := range []string{envIssuer, envDB, envMasterKeyFile} {
		for _, cmd := range []string{"create", "reenroll"} {
			t.Run(cmd+" without "+name, func(t *testing.T) {
				e := newCLIEnv(t)
				delete(e.vars, name)
				r := e.run("admin", cmd, "alice")
				if r.code != exitError || r.stdout != "" || !strings.Contains(r.stderr, name+" is not set") {
					t.Errorf("got exit %d stdout %q stderr %q", r.code, r.stdout, r.stderr)
				}
				if _, err := os.Stat(e.dbPath); !errors.Is(err, os.ErrNotExist) {
					t.Errorf("database created despite bad config: %v", err)
				}
			})
		}
	}
	t.Run("bad issuer", func(t *testing.T) {
		e := newCLIEnv(t)
		e.vars[envIssuer] = "https://iam.test/"
		if r := e.run("admin", "create", "alice"); r.code != exitError || !strings.Contains(r.stderr, envIssuer) {
			t.Errorf("got exit %d stderr %q", r.code, r.stderr)
		}
	})
}

func TestAdminReenroll(t *testing.T) {
	e := newCLIEnv(t)
	invite := e.token(e.run("admin", "create", "alice"))
	e.token(e.run("admin", "create", "bob"))
	e.exec(`UPDATE users SET status = ? WHERE username = ?`, rbac.StatusActive, "bob")

	t.Run("invited user gets a fresh enrollment link", func(t *testing.T) {
		r := e.run("admin", "reenroll", "alice")
		token := e.token(r)
		if !strings.Contains(r.stderr, "enrollment link for alice") {
			t.Errorf("stderr = %q", r.stderr)
		}
		if kind, ttl := e.link("alice"); kind != authn.LinkEnroll || !near(ttl, authn.EnrollLinkTTL) {
			t.Errorf("link: %s valid for %v, want enroll for 24 h", kind, ttl)
		}
		if _, err := e.consume(invite); !errors.Is(err, authn.ErrInvalidLink) {
			t.Errorf("earlier link = %v, want revoked", err)
		}
		if l, err := e.consume(token); err != nil || l.Username != "alice" {
			t.Errorf("new link = %+v, %v", l, err)
		}
	})

	t.Run("active user gets a 1 h re-enroll link", func(t *testing.T) {
		r := e.run("admin", "reenroll", "bob")
		token := e.token(r)
		if !strings.Contains(r.stderr, "re-enroll link for bob") {
			t.Errorf("stderr = %q", r.stderr)
		}
		if kind, ttl := e.link("bob"); kind != authn.LinkReenroll || !near(ttl, authn.ReenrollLinkTTL) {
			t.Errorf("link: %s valid for %v, want reenroll for 1 h", kind, ttl)
		}
		if l, err := e.consume(token); err != nil || l.Username != "bob" || l.Kind != authn.LinkReenroll {
			t.Errorf("link = %+v, %v; want bob reenroll", l, err)
		}
	})

	before := e.verify()
	e.exec(`UPDATE users SET status = ? WHERE username = ?`, rbac.StatusDisabled, "bob")
	refused := []struct {
		name, username, stderr string
	}{
		{"unknown user", "carol", `no user named "carol"`},
		{"disabled user", "bob", `user "bob" is disabled`},
		{"invalid username", "Bob", "username must be"},
	}
	for _, tt := range refused {
		t.Run(tt.name, func(t *testing.T) {
			r := e.run("admin", "reenroll", tt.username)
			if r.code != exitError || r.stdout != "" || !strings.Contains(r.stderr, tt.stderr) {
				t.Errorf("got exit %d stdout %q stderr %q; want exit 1, %q", r.code, r.stdout, r.stderr, tt.stderr)
			}
		})
	}
	if n := e.verify(); n != before {
		t.Errorf("audit entries = %d, want %d (refusals change nothing)", n, before)
	}
	got := e.actions()
	if last := got[len(got)-1]; last != "cli link.issued" {
		t.Errorf("last audit entry = %q, want cli link.issued", last)
	}
}

// TestAdminWhileServerWrites runs the CLI against a database another
// process-like writer (separate store and connection, as `iam serve` would
// have) is busy with: the CLI waits for the write lock instead of failing,
// and the audit chain never forks (PRD §5.8, §7).
func TestAdminWhileServerWrites(t *testing.T) {
	e := newCLIEnv(t)
	server, log := e.open()
	defer server.Close()
	ctx := t.Context()
	appendEntry := func(hold time.Duration) error {
		return log.Write(ctx, server, func(tx *audit.Tx) error {
			if err := tx.Record(ctx, audit.Actor{ID: audit.ActorSystem}, "test.write", "", ""); err != nil {
				return err
			}
			time.Sleep(hold)
			return nil
		})
	}

	// The server holds the write lock while the CLI starts.
	locked := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- log.Write(ctx, server, func(tx *audit.Tx) error {
			if err := tx.Record(ctx, audit.Actor{ID: audit.ActorSystem}, "test.write", "", ""); err != nil {
				return err
			}
			close(locked)
			time.Sleep(300 * time.Millisecond)
			return nil
		})
	}()
	<-locked
	start := time.Now()
	e.token(e.run("admin", "create", "alice"))
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if waited := time.Since(start); waited < 200*time.Millisecond {
		t.Errorf("CLI finished after %v: it didn't wait for the server's lock", waited)
	}

	// Steady writes from the server while several CLI commands run. About
	// 100 writes/s is far above a real server's rate (logins and admin
	// changes). Don't make it a tight loop: SQLite's lock isn't fair, and a
	// writer that holds it nearly all the time starves another process's
	// busy handler (it polls with up to 100 ms backoff) past busy_timeout.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var serverWrites int
	var serverErr error
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			if err := appendEntry(time.Millisecond); err != nil {
				serverErr = err
				return
			}
			serverWrites++
			time.Sleep(10 * time.Millisecond)
		}
	})
	const users = 5
	var cliWG sync.WaitGroup
	results := make([]result, users)
	for i := range users {
		cliWG.Go(func() {
			name := fmt.Sprintf("user%d", i)
			results[i] = e.run("admin", "create", name)
			if results[i].code == exitOK {
				results[i] = e.run("admin", "reenroll", name)
			}
		})
	}
	cliWG.Wait()
	close(stop)
	wg.Wait()
	if serverErr != nil {
		t.Fatalf("server writer: %v", serverErr)
	}
	for i, r := range results {
		if r.code != exitOK {
			t.Errorf("user%d: exit %d stderr %q", i, r.code, r.stderr)
		}
	}
	// 1 server entry + alice's 3, then per user 3 (create) + 1 (reenroll).
	want := int64(1 + 3 + users*4 + serverWrites)
	if n := e.verify(); n != want {
		t.Errorf("audit entries = %d, want %d", n, want)
	}
}
