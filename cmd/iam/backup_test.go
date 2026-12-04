package main

import (
	"database/sql"
	"fmt"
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

// backupDay is day n (1-based) of the dated-backup tests, in a zone east
// of UTC at 01:00 local, so a name taken from local time would be a day
// late: the date in the name is UTC (PRD §8 "iam-<UTC date>.db").
func backupDay(n int) time.Time {
	zone := time.FixedZone("UTC+2", 2*60*60)
	return time.Date(2026, 11, n, 1, 0, 0, 0, zone)
}

// dated returns the copy name for day n.
func dated(n int) string {
	return "iam-" + backupDay(n).UTC().Format(time.DateOnly) + ".db"
}

// dirNames lists the names in dir.
func dirNames(t *testing.T, dir string) []string {
	t.Helper()
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, e := range entries {
		names = append(names, e.Name())
	}
	return names
}

// `iam backup <dir>` (PRD §8): one `iam-<UTC date>.db` per day; after 15
// daily runs 14 remain and the oldest is gone. Names that aren't exactly a
// dated copy, and dated names that aren't regular files, are never
// touched. A second run on the same day replaces that day's copy.
func TestBackupDir(t *testing.T) {
	e := newCLIEnv(t)
	e.token(e.run("admin", "create", "alice"))
	dir := t.TempDir()
	others := []string{
		"iam.db",                // the fixed file of the chart before PRD v3.2
		"iam-2026-10-01.db.bak", // suffix
		"xiam-2026-10-01.db",    // prefix
		"iam-2026-13-01.db",     // not a date
		"iam-2026-02-30.db",     // not a date
		"iam-26-10-01.db",       // short year
		"IAM-2026-10-01.db",     // case
		"notes.txt",
	}
	for _, name := range others {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("keep"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// Dated names that aren't regular files: a directory and a symlink.
	if err := os.Mkdir(filepath.Join(dir, "iam-2000-01-01.db"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(dir, "notes.txt"), filepath.Join(dir, "iam-2000-01-02.db")); err != nil {
		t.Fatal(err)
	}
	others = append(others, "iam-2000-01-01.db", "iam-2000-01-02.db")

	for day := 1; day <= 16; day++ {
		e.now = func() time.Time { return backupDay(day) }
		r := e.run("backup", dir)
		if r.code != exitOK {
			t.Fatalf("day %d: exit %d, stderr %q", day, r.code, r.stderr)
		}
		path := filepath.Join(dir, dated(day))
		want := "backup written to " + path + "\n"
		if day > backupsKept {
			want += "removed old backup " + filepath.Join(dir, dated(day-backupsKept)) + "\n"
		}
		if r.stdout != want {
			t.Errorf("day %d: stdout = %q, want %q", day, r.stdout, want)
		}
		head, _ := e.checkCopy(path)
		if head.Action != "backup.started" || head.Details != "file="+path {
			t.Errorf("day %d: copy's newest entry = %+v", day, head)
		}
		for _, f := range []string{path + "-wal", path + "-shm"} {
			os.Remove(f) // made by opening the copy
		}
	}
	var want []string
	for day := 16 - backupsKept + 1; day <= 16; day++ {
		want = append(want, dated(day))
	}
	want = append(want, others...)
	slices.Sort(want)
	if got := dirNames(t, dir); !slices.Equal(got, want) {
		t.Errorf("dir = %v\nwant %v", got, want)
	}
	for _, name := range others[:8] {
		if b, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(b) != "keep" {
			t.Errorf("%s changed: %q, %v", name, b, err)
		}
	}

	// The removals are on record in backup.written.
	var details []string
	s, _ := e.open()
	if err := s.Read(t.Context(), func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(t.Context(), `SELECT details FROM audit_log WHERE action = 'backup.written' ORDER BY seq`)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var d string
			if err := rows.Scan(&d); err != nil {
				return err
			}
			details = append(details, d)
		}
		return rows.Err()
	}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	if len(details) != 16 {
		t.Fatalf("backup.written entries = %d, want 16", len(details))
	}
	if want := "file=" + filepath.Join(dir, dated(15)) + " removed=" + dated(1); details[14] != want {
		t.Errorf("day 15 backup.written = %q, want %q", details[14], want)
	}
	if want := "file=" + filepath.Join(dir, dated(3)); details[2] != want {
		t.Errorf("day 3 backup.written = %q, want %q", details[2], want)
	}

	// Same day again: that day's copy is replaced, nothing is removed.
	before := dirNames(t, dir)
	r := e.run("backup", dir+string(os.PathSeparator))
	if r.code != exitOK || r.stdout != "backup written to "+filepath.Join(dir, dated(16))+"\n" {
		t.Fatalf("same day: exit %d, stdout %q, stderr %q", r.code, r.stdout, r.stderr)
	}
	if got := dirNames(t, dir); !slices.Equal(got, before) {
		t.Errorf("same day: dir = %v, want %v", got, before)
	}
	head, _ := e.checkCopy(filepath.Join(dir, dated(16)))
	if want := e.verify() - 1; head.Seq != want {
		t.Errorf("same day: copy's head = %d, want %d (the second run's backup.started)", head.Seq, want)
	}
}

// fillBackups writes copies named for days first..last into dir.
func fillBackups(t *testing.T, dir string, first, last int) {
	t.Helper()
	for day := first; day <= last; day++ {
		if err := os.WriteFile(filepath.Join(dir, dated(day)), []byte("old"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

// A failed backup deletes nothing (PRD §8 keeps copies only once the new
// one is in place): here the day's name is the live database, which
// Backup refuses. The attempt is audited, and nothing claims it was
// written.
func TestBackupDirFailedDeletesNothing(t *testing.T) {
	e := newCLIEnv(t)
	dir := t.TempDir()
	e.now = func() time.Time { return backupDay(20) }
	e.dbPath = filepath.Join(dir, dated(20))
	e.vars[envDB] = e.dbPath
	e.token(e.run("admin", "create", "alice"))
	fillBackups(t, dir, 1, 19)
	before := dirNames(t, dir)

	r := e.run("backup", dir)
	if r.code != exitError || !strings.Contains(r.stderr, "is the live database") {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
	if strings.Contains(r.stdout, "removed") {
		t.Errorf("stdout = %q", r.stdout)
	}
	if got := dirNames(t, dir); !slices.Equal(got, before) {
		t.Errorf("dir = %v, want %v", got, before)
	}
	if got := e.actions(); got[len(got)-1] != "cli backup.started" {
		t.Errorf("audit = %v, want it to end with cli backup.started", got)
	}
	e.verify()
}

// Pruning never deletes the live database, even when IAM_DB sits in the
// backup directory under an old dated name, and always keeps the copy it
// just wrote.
func TestBackupDirKeepsLiveAndNew(t *testing.T) {
	e := newCLIEnv(t)
	dir := t.TempDir()
	e.dbPath = filepath.Join(dir, "iam-2000-01-01.db")
	e.vars[envDB] = e.dbPath
	e.token(e.run("admin", "create", "alice"))
	fillBackups(t, dir, 1, 25) // 25 copies, five after the run's day
	e.now = func() time.Time { return backupDay(20) }

	r := e.run("backup", dir)
	if r.code != exitOK {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
	want := []string{"iam-2000-01-01.db"}
	for day := 20 - backupsKept + 1; day <= 25; day++ {
		want = append(want, dated(day))
	}
	if got := dirNames(t, dir); !slices.Equal(got, want) {
		t.Errorf("dir = %v\nwant %v", got, want)
	}
	if status, _ := e.user("alice"); status != "invited" {
		t.Errorf("live database lost alice: %q", status)
	}
	e.checkCopy(filepath.Join(dir, dated(20)))
	e.verify()
}

// Copies dated after today (a node clock that ran ahead) are not counted
// toward the 14 and never deleted, so they can't crowd out real copies
// (PRD §8); each run reports them on stdout and in backup.written.
func TestBackupDirFutureDated(t *testing.T) {
	e := newCLIEnv(t)
	e.token(e.run("admin", "create", "alice"))
	dir := t.TempDir()
	var future []string
	for d := 1; d <= 13; d++ {
		name := fmt.Sprintf("iam-2099-01-%02d.db", d)
		future = append(future, name)
		if err := os.WriteFile(filepath.Join(dir, name), []byte("future"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	fillBackups(t, dir, 1, 12) // 12 real copies before the runs

	var kept string
	for _, name := range future {
		kept += "kept future-dated backup " + filepath.Join(dir, name) + " (not counted or deleted; check the node clock)\n"
	}
	for day := 13; day <= 15; day++ {
		e.now = func() time.Time { return backupDay(day) }
		r := e.run("backup", dir)
		if r.code != exitOK {
			t.Fatalf("day %d: exit %d, stderr %q", day, r.code, r.stderr)
		}
		want := "backup written to " + filepath.Join(dir, dated(day)) + "\n"
		if day == 15 {
			want += "removed old backup " + filepath.Join(dir, dated(1)) + "\n"
		}
		if want += kept; r.stdout != want {
			t.Errorf("day %d: stdout = %q, want %q", day, r.stdout, want)
		}
		os.Remove(filepath.Join(dir, dated(day)) + "-wal")
		os.Remove(filepath.Join(dir, dated(day)) + "-shm")
	}

	var want []string
	for day := 2; day <= 15; day++ { // 14 real copies, the 3 new ones included
		want = append(want, dated(day))
	}
	want = append(want, future...)
	if got := dirNames(t, dir); !slices.Equal(got, want) {
		t.Errorf("dir = %v\nwant %v", got, want)
	}
	for _, name := range future {
		if b, err := os.ReadFile(filepath.Join(dir, name)); err != nil || string(b) != "future" {
			t.Errorf("%s changed: %q, %v", name, b, err)
		}
	}

	var details string
	s, _ := e.open()
	if err := s.Read(t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(t.Context(), `SELECT details FROM audit_log WHERE action = 'backup.written' ORDER BY seq DESC LIMIT 1`).Scan(&details)
	}); err != nil {
		t.Fatal(err)
	}
	s.Close()
	wantDetails := "file=" + filepath.Join(dir, dated(15)) + " removed=" + dated(1) + " future=" + strings.Join(future, ",")
	if details != wantDetails {
		t.Errorf("backup.written = %q, want %q", details, wantDetails)
	}
	e.verify()
}

// A path ending in a separator that isn't a directory is refused before
// anything is written or audited.
func TestBackupDirMissing(t *testing.T) {
	e := newCLIEnv(t)
	e.token(e.run("admin", "create", "alice"))
	missing := filepath.Join(t.TempDir(), "nope") + string(os.PathSeparator)
	r := e.run("backup", missing)
	if r.code != exitError || !strings.Contains(r.stderr, "is not a directory") {
		t.Fatalf("exit %d, stderr %q", r.code, r.stderr)
	}
	if got := e.actions(); len(got) != 3 {
		t.Errorf("audit = %v, want alice's 3 entries", got)
	}
}
