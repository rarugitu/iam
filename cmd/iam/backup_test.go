package main

import (
	"database/sql"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/store"
)

// checkCopy opens a backup the way a restore would and verifies its audit
// chain with the master key. It returns the copy's newest entry and the
// number of users in it.
func (e *cliEnv) checkCopy(path string) (head audit.Entry, users int) {
	e.t.Helper()
	ctx := e.t.Context()
	s, err := store.Open(ctx, path)
	if err != nil {
		e.t.Fatalf("open copy: %v", err)
	}
	defer s.Close()
	l, err := audit.New(e.key, slog.New(slog.NewJSONHandler(io.Discard, nil)), time.Now)
	if err != nil {
		e.t.Fatal(err)
	}
	st, err := l.Check(ctx, s)
	if err != nil {
		e.t.Fatalf("check copy: %v", err)
	}
	if st.Broken != nil {
		e.t.Fatalf("copy's audit chain is broken: %v", st.Broken)
	}
	if err := s.Read(ctx, func(tx *sql.Tx) error {
		var n int64
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM audit_log`).Scan(&n); err != nil {
			return err
		}
		if n != st.Head {
			e.t.Errorf("copy has %d entries, head %d", n, st.Head)
		}
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM users`).Scan(&users); err != nil {
			return err
		}
		return tx.QueryRowContext(ctx, `SELECT seq, actor, action, details FROM audit_log WHERE seq = ?`, st.Head).
			Scan(&head.Seq, &head.Actor, &head.Action, &head.Details)
	}); err != nil {
		e.t.Fatal(err)
	}
	return head, users
}

// `iam backup <file>` (PRD §8): a copy that opens and verifies, audited as
// cli before the copy is made, so the copy records its own making, and
// again once it is written (PRD §5.8 "admin CLI actions"). Running it
// again replaces the file.
func TestBackupCmd(t *testing.T) {
	e := newCLIEnv(t)
	e.token(e.run("admin", "create", "alice"))
	delete(e.vars, envIssuer) // not needed by backup
	path := filepath.Join(t.TempDir(), "iam-backup.db")

	for round := 1; round <= 2; round++ {
		r := e.run("backup", path)
		if r.code != exitOK {
			t.Fatalf("round %d: exit %d, stderr %q", round, r.code, r.stderr)
		}
		if want := "backup written to " + path + "\n"; r.stdout != want {
			t.Errorf("stdout = %q, want %q", r.stdout, want)
		}
		for _, action := range []string{"backup.started", "backup.written"} {
			if !strings.Contains(r.stderr, `"action":"`+action+`"`) {
				t.Errorf("no %s witness on stderr: %q", action, r.stderr)
			}
		}
		head, users := e.checkCopy(path)
		if head.Actor != audit.ActorCLI || head.Action != "backup.started" || head.Details != "file="+path {
			t.Errorf("copy's newest entry = %+v, want cli backup.started file=%s", head, path)
		}
		// alice's 3 entries, then started + written per earlier backup.
		if want := int64(3 + 2*(round-1) + 1); head.Seq != want {
			t.Errorf("copy's head = %d, want %d", head.Seq, want)
		}
		if users != 1 {
			t.Errorf("copy has %d users, want 1", users)
		}
		for _, f := range []string{path + "-wal", path + "-shm"} {
			os.Remove(f) // made by opening the copy
		}
	}
	if got, want := e.actions(), []string{
		"cli user.created", "cli role.granted", "cli link.issued",
		"cli backup.started", "cli backup.written",
		"cli backup.started", "cli backup.written",
	}; !slices.Equal(got, want) {
		t.Errorf("live audit = %v, want %v", got, want)
	}
	e.verify()
}

// Refusals: no config, or the live database as the target. Neither
// touches the live database's data or chain.
func TestBackupCmdRefused(t *testing.T) {
	e := newCLIEnv(t)
	e.token(e.run("admin", "create", "alice"))

	r := e.run("backup", e.dbPath)
	if r.code != exitError || !strings.Contains(r.stderr, "is the live database") {
		t.Fatalf("backup to IAM_DB: exit %d, stderr %q", r.code, r.stderr)
	}
	if status, admin := e.user("alice"); status != "invited" || !admin {
		t.Errorf("alice = %s admin=%v after the refused backup", status, admin)
	}
	// The attempt is on record, and nothing says a copy was written.
	if got := e.actions(); len(got) != 4 || got[3] != "cli backup.started" {
		t.Errorf("audit = %v, want alice's 3 entries + cli backup.started", got)
	}
	e.verify()

	out := filepath.Join(t.TempDir(), "b.db")
	delete(e.vars, envMasterKeyFile)
	r = e.run("backup", out)
	if r.code != exitError || !strings.Contains(r.stderr, "IAM_MASTER_KEY_FILE is not set") {
		t.Fatalf("no master key: exit %d, stderr %q", r.code, r.stderr)
	}
	if _, err := os.Stat(out); !os.IsNotExist(err) {
		t.Errorf("a copy was made without an audit entry: %v", err)
	}
}

// Backups while the server appends audit entries: every copy opens and its
// chain verifies up to its head, and the live chain never forks (PRD §5.8).
// That a copy taken during a write is consistent (PRD §8) is proven at the
// store level by TestBackupDuringWrites; this test's database is too small
// for a copy to overlap many writes.
func TestBackupWhileServerWrites(t *testing.T) {
	e := newCLIEnv(t)
	server, log := e.open()
	defer server.Close()
	ctx := t.Context()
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
			if err := log.Write(ctx, server, func(tx *audit.Tx) error {
				return tx.Record(ctx, audit.Actor{ID: audit.ActorSystem}, "test.write", "", "")
			}); err != nil {
				serverErr = err
				return
			}
			serverWrites++
			time.Sleep(time.Millisecond)
		}
	})
	const backups = 5
	dir := t.TempDir()
	var heads []int64
	for i := range backups {
		path := filepath.Join(dir, "b.db")
		r := e.run("backup", path)
		if r.code != exitOK {
			t.Fatalf("backup %d: exit %d, stderr %q", i, r.code, r.stderr)
		}
		head, _ := e.checkCopy(path)
		heads = append(heads, head.Seq)
		for _, f := range []string{path, path + "-wal", path + "-shm"} {
			os.Remove(f)
		}
		time.Sleep(20 * time.Millisecond)
	}
	close(stop)
	wg.Wait()
	if serverErr != nil {
		t.Fatalf("server writer: %v", serverErr)
	}
	for i := 1; i < len(heads); i++ {
		if heads[i] <= heads[i-1]+1 {
			t.Errorf("copy heads %v: no server writes between backups %d and %d", heads, i-1, i)
		}
	}
	if n := e.verify(); n != int64(2*backups+serverWrites) {
		t.Errorf("live audit entries = %d, want %d", n, 2*backups+serverWrites)
	}
}
