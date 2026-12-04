package store

import (
	"context"
	"database/sql"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"testing/fstest"
	"time"
)

func mapFS(files map[string]string) fstest.MapFS {
	m := fstest.MapFS{}
	for name, body := range files {
		m[name] = &fstest.MapFile{Data: []byte(body)}
	}
	return m
}

var twoMigrations = map[string]string{
	"0001_parent.sql": "CREATE TABLE parent (id INTEGER PRIMARY KEY);",
	"0002_child.sql": `CREATE TABLE child (
		id INTEGER PRIMARY KEY,
		parent_id INTEGER NOT NULL REFERENCES parent(id) ON DELETE CASCADE
	);
	CREATE TABLE counter (n INTEGER NOT NULL);
	INSERT INTO counter (n) VALUES (0);`,
}

func openTest(t *testing.T, path string, files map[string]string) *Store {
	t.Helper()
	s, err := open(t.Context(), path, mapFS(files))
	if err != nil {
		t.Fatalf("open: %v", err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

func userVersion(t *testing.T, s *Store) int {
	t.Helper()
	var v int
	if err := s.db.QueryRowContext(t.Context(), "PRAGMA user_version").Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestOpenEmbedded(t *testing.T) {
	s, err := Open(t.Context(), filepath.Join(t.TempDir(), "iam.db"))
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	defer s.Close()
	sub, err := fs.Sub(embedded, "migrations")
	if err != nil {
		t.Fatal(err)
	}
	ms, err := loadMigrations(sub)
	if err != nil {
		t.Fatal(err)
	}
	if got := userVersion(t, s); got != len(ms) {
		t.Errorf("user_version = %d, want %d", got, len(ms))
	}
}

func TestPragmas(t *testing.T) {
	s := openTest(t, filepath.Join(t.TempDir(), "iam.db"), twoMigrations)
	tests := []struct {
		pragma string
		want   string
	}{
		{"foreign_keys", "1"},
		{"journal_mode", "wal"},
		{"busy_timeout", "5000"},
		{"temp_store", "2"},     // MEMORY
		{"cache_size", "-1024"}, // KiB: idle RSS after a full audit verification (PRD §9)
	}
	for _, tc := range tests {
		t.Run(tc.pragma, func(t *testing.T) {
			var got string
			if err := s.db.QueryRowContext(t.Context(), "PRAGMA "+tc.pragma).Scan(&got); err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Errorf("PRAGMA %s = %q, want %q", tc.pragma, got, tc.want)
			}
		})
	}
	if n := s.db.Stats().MaxOpenConnections; n != 1 {
		t.Errorf("MaxOpenConnections = %d, want 1", n)
	}
}

func TestForeignKeysEnforced(t *testing.T) {
	s := openTest(t, filepath.Join(t.TempDir(), "iam.db"), twoMigrations)
	ctx := t.Context()

	err := s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO child (id, parent_id) VALUES (1, 42)")
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "FOREIGN KEY") {
		t.Fatalf("insert with missing parent: err = %v, want FOREIGN KEY constraint failure", err)
	}

	// ON DELETE CASCADE only works with foreign_keys on.
	err = s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO parent (id) VALUES (1)"); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "INSERT INTO child (id, parent_id) VALUES (1, 1)"); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, "DELETE FROM parent WHERE id = 1")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM child").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("children after parent delete = %d, want 0 (cascade)", n)
	}
}

func TestMigrations(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iam.db")
	ctx := t.Context()

	s := openTest(t, path, map[string]string{"0001_parent.sql": twoMigrations["0001_parent.sql"]})
	if got := userVersion(t, s); got != 1 {
		t.Fatalf("user_version after first open = %d, want 1", got)
	}
	if err := s.Write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, "INSERT INTO parent (id) VALUES (7)")
		return err
	}); err != nil {
		t.Fatal(err)
	}
	s.Close()

	// Advancing applies only the new migration: re-running 0001 would fail
	// on CREATE TABLE parent.
	s = openTest(t, path, twoMigrations)
	if got := userVersion(t, s); got != 2 {
		t.Fatalf("user_version after second open = %d, want 2", got)
	}
	s.Close()

	// Re-running with nothing new is a no-op and keeps the data.
	s = openTest(t, path, twoMigrations)
	if got := userVersion(t, s); got != 2 {
		t.Errorf("user_version after third open = %d, want 2", got)
	}
	var id int
	if err := s.db.QueryRowContext(ctx, "SELECT id FROM parent").Scan(&id); err != nil || id != 7 {
		t.Errorf("parent row = %d, %v; want 7", id, err)
	}
	var n int
	if err := s.db.QueryRowContext(ctx, "SELECT n FROM counter").Scan(&n); err != nil || n != 0 {
		t.Errorf("counter = %d, %v; want one row with 0", n, err)
	}
}

func TestMigrationFailureRollsBack(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iam.db")
	_, err := open(t.Context(), path, mapFS(map[string]string{
		"0001_parent.sql": twoMigrations["0001_parent.sql"],
		"0002_broken.sql": "CREATE TABLE ok (id INTEGER); THIS IS NOT SQL;",
	}))
	if err == nil {
		t.Fatal("open with a broken migration succeeded")
	}

	s := openTest(t, path, nil)
	if got := userVersion(t, s); got != 0 {
		t.Errorf("user_version after failed migration = %d, want 0", got)
	}
	var n int
	if err := s.db.QueryRowContext(t.Context(),
		"SELECT count(*) FROM sqlite_schema WHERE name IN ('parent', 'ok')").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("%d tables left behind by a failed migration run, want 0", n)
	}
}

func TestNewerDatabaseRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iam.db")
	s := openTest(t, path, twoMigrations)
	s.Close()

	_, err := open(t.Context(), path, mapFS(map[string]string{"0001_parent.sql": twoMigrations["0001_parent.sql"]}))
	if err == nil || !strings.Contains(err.Error(), "newer than this binary") {
		t.Fatalf("open with older binary: err = %v, want refusal", err)
	}
}

func TestBadMigrationNames(t *testing.T) {
	tests := []struct {
		name  string
		files map[string]string
	}{
		{"no padding", map[string]string{"1_parent.sql": ""}},
		{"not sql", map[string]string{"0001_parent.txt": ""}},
		{"uppercase", map[string]string{"0001_Parent.sql": ""}},
		{"starts at 2", map[string]string{"0002_parent.sql": ""}},
		{"gap", map[string]string{"0001_a.sql": "", "0003_c.sql": ""}},
		{"duplicate version", map[string]string{"0001_a.sql": "", "0001_b.sql": ""}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := loadMigrations(mapFS(tc.files)); err == nil {
				t.Error("loadMigrations succeeded, want error")
			}
		})
	}

	ms, err := loadMigrations(mapFS(map[string]string{".gitkeep": "", "0001_a.sql": "x"}))
	if err != nil || len(ms) != 1 {
		t.Errorf("dot-file not skipped: %v, %d migrations", err, len(ms))
	}
}

func TestOpenBadPath(t *testing.T) {
	for _, p := range []string{"", filepath.Join(t.TempDir(), "iam.db?mode=ro")} {
		if _, err := open(t.Context(), p, mapFS(nil)); err == nil {
			t.Errorf("open(%q) succeeded, want error", p)
		}
	}
}

func TestWriteRollsBackOnError(t *testing.T) {
	s := openTest(t, filepath.Join(t.TempDir(), "iam.db"), twoMigrations)
	ctx := t.Context()
	boom := errors.New("boom")
	err := s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO parent (id) VALUES (1)"); err != nil {
			return err
		}
		return boom
	})
	if !errors.Is(err, boom) {
		t.Fatalf("Write err = %v, want %v", err, boom)
	}
	var n int
	if err := s.db.QueryRowContext(ctx, "SELECT count(*) FROM parent").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("rows after rolled-back write = %d, want 0", n)
	}
}

// A write whose ctx is cancelled before Commit commits nothing, and its
// error names the cancellation even when database/sql has already rolled
// the transaction back and Commit reports only sql.ErrTxDone (PRD §8: a
// shutdown during startup is not a failed start).
func TestWriteCancelledBeforeCommit(t *testing.T) {
	s := openTest(t, filepath.Join(t.TempDir(), "iam.db"), twoMigrations)
	ctx, cancel := context.WithCancel(t.Context())
	err := s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, "INSERT INTO parent (id) VALUES (1)"); err != nil {
			return err
		}
		cancel()
		// Wait for database/sql's own rollback, so Commit sees a done
		// transaction: the case that used to lose the cause.
		deadline := time.Now().Add(5 * time.Second)
		for {
			_, err := tx.ExecContext(context.Background(), "SELECT 1")
			if errors.Is(err, sql.ErrTxDone) {
				return nil
			}
			if time.Now().After(deadline) {
				return errors.New("transaction not rolled back within 5 s")
			}
			time.Sleep(time.Millisecond)
		}
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Write err = %v, want context.Canceled", err)
	}
	var n int
	if err := s.db.QueryRowContext(t.Context(), "SELECT count(*) FROM parent").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Errorf("rows after cancelled write = %d, want 0", n)
	}
}

// A second process's write (the CLI while the server runs, PRD §7) waits
// for the first to commit instead of failing with SQLITE_BUSY.
func TestSecondConnectionWriteWaits(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iam.db")
	server := openTest(t, path, twoMigrations)
	cli := openTest(t, path, twoMigrations)
	ctx := t.Context()

	holding := make(chan struct{})
	release := make(chan struct{})
	serverDone := make(chan error, 1)
	go func() {
		serverDone <- server.Write(ctx, func(tx *sql.Tx) error {
			if _, err := tx.ExecContext(ctx, "UPDATE counter SET n = n + 1"); err != nil {
				return err
			}
			close(holding)
			<-release
			return nil
		})
	}()
	<-holding

	cliDone := make(chan error, 1)
	go func() {
		cliDone <- cli.Write(ctx, func(tx *sql.Tx) error {
			var n int
			if err := tx.QueryRowContext(ctx, "SELECT n FROM counter").Scan(&n); err != nil {
				return err
			}
			_, err := tx.ExecContext(ctx, "UPDATE counter SET n = ?", n+10)
			return err
		})
	}()

	select {
	case err := <-cliDone:
		t.Fatalf("second write finished while the first held the lock: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	if err := <-serverDone; err != nil {
		t.Fatalf("first write: %v", err)
	}
	if err := <-cliDone; err != nil {
		t.Fatalf("second write failed instead of waiting: %v", err)
	}

	var n int
	if err := server.db.QueryRowContext(ctx, "SELECT n FROM counter").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 11 {
		t.Errorf("counter = %d, want 11 (second write must see the first)", n)
	}
}

// Read-modify-write from two processes never loses an update or errors:
// the property the audit chain relies on (PRD §5.8). With deferred
// transactions the reader's lock upgrade fails with SQLITE_BUSY.
func TestConcurrentReadModifyWrite(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iam.db")
	stores := []*Store{openTest(t, path, twoMigrations), openTest(t, path, twoMigrations)}
	ctx := context.Background()
	const perStore = 50

	var wg sync.WaitGroup
	errs := make(chan error, len(stores)*perStore)
	for _, s := range stores {
		wg.Go(func() {
			for range perStore {
				errs <- s.Write(ctx, func(tx *sql.Tx) error {
					var n int
					if err := tx.QueryRowContext(ctx, "SELECT n FROM counter").Scan(&n); err != nil {
						return err
					}
					_, err := tx.ExecContext(ctx, "UPDATE counter SET n = ?", n+1)
					return err
				})
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatalf("concurrent write: %v", err)
		}
	}
	var n int
	if err := stores[0].db.QueryRowContext(ctx, "SELECT n FROM counter").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != len(stores)*perStore {
		t.Errorf("counter = %d, want %d", n, len(stores)*perStore)
	}
}

// Read is one snapshot that doesn't hold up writers: another process can
// commit while a long read (audit verification) runs, and the read keeps
// seeing the state it started with.
func TestReadSnapshotDoesNotBlockWriters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iam.db")
	reader := openTest(t, path, twoMigrations)
	writer := openTest(t, path, twoMigrations)
	ctx := t.Context()

	err := reader.Read(ctx, func(tx *sql.Tx) error {
		var before int
		if err := tx.QueryRowContext(ctx, "SELECT n FROM counter").Scan(&before); err != nil {
			return err
		}
		start := time.Now()
		if err := writer.Write(ctx, func(wtx *sql.Tx) error {
			_, err := wtx.ExecContext(ctx, "UPDATE counter SET n = n + 1")
			return err
		}); err != nil {
			t.Fatalf("write during read: %v", err)
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("write waited %v for the reader", d)
		}
		var after int
		if err := tx.QueryRowContext(ctx, "SELECT n FROM counter").Scan(&after); err != nil {
			return err
		}
		if after != before {
			t.Errorf("read saw %d then %d inside one snapshot", before, after)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("Read: %v", err)
	}
}

// A failing fn's error comes back unchanged.
func TestReadReturnsError(t *testing.T) {
	s := openTest(t, filepath.Join(t.TempDir(), "iam.db"), twoMigrations)
	want := errors.New("boom")
	if err := s.Read(t.Context(), func(*sql.Tx) error { return want }); !errors.Is(err, want) {
		t.Errorf("Read error = %v, want %v", err, want)
	}
}

// An up-to-date database whose file is read-only still opens and reads
// (migrate takes no write lock when there is nothing to apply), but
// CheckWritable fails: what /readyz reports (PRD §8).
func TestOpenReadOnlyUpToDate(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "iam.db")
	s, err := Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.CheckWritable(t.Context()); err != nil {
		t.Fatalf("CheckWritable on a writable DB: %v", err)
	}
	s.Close()
	readOnly(t, path)
	s, err = Open(t.Context(), path)
	if err != nil {
		t.Fatalf("Open read-only, up-to-date DB: %v", err)
	}
	defer s.Close()
	err = s.Read(t.Context(), func(tx *sql.Tx) error {
		var n int
		return tx.QueryRowContext(t.Context(), "SELECT count(*) FROM clients").Scan(&n)
	})
	if err != nil {
		t.Fatalf("read from read-only DB: %v", err)
	}
	if err := s.CheckWritable(t.Context()); err == nil || !strings.Contains(err.Error(), "readonly") {
		t.Fatalf("CheckWritable on a read-only DB: err = %v, want readonly error", err)
	}

	// A read-only database that still needs a migration can't be opened.
	old := filepath.Join(dir, "old.db")
	s1 := openTest(t, old, map[string]string{"0001_parent.sql": twoMigrations["0001_parent.sql"]})
	s1.Close()
	readOnly(t, old)
	if s2, err := open(t.Context(), old, mapFS(twoMigrations)); err == nil {
		s2.Close()
		t.Fatal("open with a pending migration on a read-only DB succeeded")
	}
}

// readOnly makes the file at path read-only, skipping the test if that
// doesn't stop writes (running as root).
func readOnly(t *testing.T, path string) {
	t.Helper()
	if err := os.Chmod(path, 0o444); err != nil {
		t.Fatal(err)
	}
	if f, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
		f.Close()
		t.Skip("file still writable after chmod (running as root?)")
	}
}

// Two processes opening a database that needs migrating at the same moment
// both see the old version in their read transaction; the second must
// re-read under the write lock instead of re-applying migrations.
//
// The file already exists in WAL mode: two processes creating a brand-new
// file at once can get SQLITE_BUSY without the busy handler while one of
// them switches it to WAL (true before this check existed too).
func TestConcurrentMigrate(t *testing.T) {
	for i := range 10 {
		path := filepath.Join(t.TempDir(), "iam.db")
		existing := map[string]string{} // version 0
		if i%2 == 1 {
			existing["0001_parent.sql"] = twoMigrations["0001_parent.sql"] // version 1
		}
		openTest(t, path, existing).Close()
		var wg sync.WaitGroup
		errs := make([]error, 4)
		for g := range errs {
			wg.Go(func() {
				s, err := open(t.Context(), path, mapFS(twoMigrations))
				if err == nil {
					s.Close()
				}
				errs[g] = err
			})
		}
		wg.Wait()
		for g, err := range errs {
			if err != nil {
				t.Fatalf("round %d, opener %d: %v", i, g, err)
			}
		}
		if v := userVersion(t, openTest(t, path, twoMigrations)); v != 2 {
			t.Fatalf("round %d: user_version = %d, want 2", i, v)
		}
	}
}
