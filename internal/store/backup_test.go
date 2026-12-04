package store

import (
	"context"
	"database/sql"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// counted reads the counter and the number of child rows, which every
// test write changes together in one transaction.
func counted(t *testing.T, s *Store) (counter, children int) {
	t.Helper()
	if err := s.Read(t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(t.Context(),
			`SELECT (SELECT n FROM counter), (SELECT count(*) FROM child)`).Scan(&counter, &children)
	}); err != nil {
		t.Fatal(err)
	}
	return counter, children
}

// addChild inserts a child row and bumps the counter in one transaction.
func addChild(ctx context.Context, s *Store) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO parent (id) VALUES (1)`); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO child (parent_id) VALUES (1)`); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE counter SET n = n + 1`)
		return err
	})
}

// leftovers lists the backup temp files in dir.
func leftovers(t *testing.T, dir string) []string {
	t.Helper()
	tmps, err := filepath.Glob(filepath.Join(dir, ".*.tmp"))
	if err != nil {
		t.Fatal(err)
	}
	return tmps
}

// `iam backup` copies with VACUUM INTO (PRD §8): the copy opens with the
// same schema version and data, is private to the owner, and replaces an
// earlier copy at the same path.
func TestBackup(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, filepath.Join(dir, "live.db"), twoMigrations)
	for range 3 {
		if err := addChild(t.Context(), s); err != nil {
			t.Fatal(err)
		}
	}
	copyPath := filepath.Join(dir, "backup.db")
	for want := 3; want <= 4; want++ {
		if err := s.Backup(t.Context(), copyPath); err != nil {
			t.Fatalf("Backup: %v", err)
		}
		fi, err := os.Stat(copyPath)
		if err != nil {
			t.Fatal(err)
		}
		if mode := fi.Mode().Perm(); mode != 0o600 {
			t.Errorf("copy mode = %o, want 600", mode)
		}
		// The copy is self-contained: no -wal file goes with it.
		if _, err := os.Stat(copyPath + "-wal"); !os.IsNotExist(err) {
			t.Errorf("copy has a -wal file before it is opened: %v", err)
		}
		c := openTest(t, copyPath, twoMigrations)
		if v := userVersion(t, c); v != 2 {
			t.Errorf("copy user_version = %d, want 2", v)
		}
		if n, kids := counted(t, c); n != want || kids != want {
			t.Errorf("copy has counter %d, %d children; want %d", n, kids, want)
		}
		c.Close()
		os.Remove(copyPath + "-wal")
		os.Remove(copyPath + "-shm")
		if tmps := leftovers(t, dir); len(tmps) != 0 {
			t.Errorf("temp files left: %v", tmps)
		}
		// The second round overwrites the first copy.
		if err := addChild(t.Context(), s); err != nil {
			t.Fatal(err)
		}
	}
}

// Backup never overwrites the live database or its WAL and shared-memory
// files, by any name; a failed backup leaves the earlier copy as it was and
// no temp file behind.
func TestBackupRefused(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "live.db")
	s := openTest(t, live, twoMigrations)
	if err := addChild(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.db")
	if err := os.Symlink(live, link); err != nil {
		t.Fatal(err)
	}
	hard := filepath.Join(dir, "hard.db")
	if err := os.Link(live, hard); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{live, live + "-wal", live + "-shm", link, hard,
		filepath.Join(dir, ".", "live.db")} {
		t.Run(filepath.Base(path), func(t *testing.T) {
			err := s.Backup(t.Context(), path)
			if err == nil || !strings.Contains(err.Error(), "live database") {
				t.Fatalf("Backup(%s) = %v, want refused", path, err)
			}
			if n, kids := counted(t, s); n != 1 || kids != 1 {
				t.Fatalf("live database changed: counter %d, %d children", n, kids)
			}
			if tmps := leftovers(t, dir); len(tmps) != 0 {
				t.Errorf("temp files left: %v", tmps)
			}
		})
	}

	// The temporary name of the target is the live database: removing a
	// stale temp file would delete it.
	t.Run("temp name", func(t *testing.T) {
		d := t.TempDir()
		hidden := openTest(t, filepath.Join(d, ".x.db.tmp"), twoMigrations)
		if err := addChild(t.Context(), hidden); err != nil {
			t.Fatal(err)
		}
		err := hidden.Backup(t.Context(), filepath.Join(d, "x.db"))
		if err == nil || !strings.Contains(err.Error(), "live database") {
			t.Fatalf("Backup = %v, want refused", err)
		}
		if n, _ := counted(t, hidden); n != 1 {
			t.Fatalf("live database changed: counter %d", n)
		}
	})

	old := filepath.Join(dir, "old.db")
	if err := os.WriteFile(old, []byte("yesterday"), 0o600); err != nil {
		t.Fatal(err)
	}
	canceled, cancel := context.WithCancel(t.Context())
	cancel()
	failures := []struct {
		name string
		ctx  context.Context
		path string
	}{
		{"missing directory", t.Context(), filepath.Join(dir, "missing", "b.db")},
		{"target is a directory", t.Context(), t.TempDir()},
		{"canceled", canceled, old},
	}
	for _, f := range failures {
		t.Run(f.name, func(t *testing.T) {
			if err := s.Backup(f.ctx, f.path); err == nil {
				t.Fatal("Backup succeeded")
			}
			if tmps := leftovers(t, filepath.Dir(f.path)); len(tmps) != 0 {
				t.Errorf("temp files left: %v", tmps)
			}
			if b, err := os.ReadFile(old); err != nil || string(b) != "yesterday" {
				t.Errorf("earlier copy = %q, %v; want it unchanged", b, err)
			}
		})
	}
}

// A backup taken while another process writes is one consistent snapshot:
// every write changes the counter and the child rows together, so a torn
// copy would show them apart (PRD §8 "consistent while the server runs").
// The writer is never blocked for long, because VACUUM INTO takes no write
// lock.
func TestBackupDuringWrites(t *testing.T) {
	dir := t.TempDir()
	live := filepath.Join(dir, "live.db")
	s := openTest(t, live, twoMigrations)
	server := openTest(t, live, twoMigrations) // the server's own connection
	// Enough data (~10 MB) that each copy takes a while.
	if err := server.Write(t.Context(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(t.Context(), `INSERT INTO parent (id) VALUES (1)`); err != nil {
			return err
		}
		_, err := tx.ExecContext(t.Context(), `
			WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 50000)
			INSERT INTO child (parent_id) SELECT 1 FROM n;
			UPDATE counter SET n = 50000;
			CREATE TABLE pad (b BLOB);
			WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 2500)
			INSERT INTO pad SELECT randomblob(4000) FROM n;`)
		return err
	}); err != nil {
		t.Fatal(err)
	}

	stop := make(chan struct{})
	var wg sync.WaitGroup
	var writes atomic.Int64
	var slowest time.Duration
	var writeErr error
	wg.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			start := time.Now()
			if err := addChild(t.Context(), server); err != nil {
				writeErr = err
				return
			}
			slowest = max(slowest, time.Since(start))
			writes.Add(1)
			time.Sleep(time.Millisecond)
		}
	})
	const copies = 5
	var during int64
	for i := range copies {
		path := filepath.Join(dir, "copy.db")
		before := writes.Load()
		if err := s.Backup(t.Context(), path); err != nil {
			t.Fatalf("Backup %d: %v", i, err)
		}
		during += writes.Load() - before
		c := openTest(t, path, twoMigrations)
		n, kids := counted(t, c)
		if n != kids || n < 50000 {
			t.Errorf("copy %d is torn: counter %d, %d children", i, n, kids)
		}
		c.Close()
		for _, f := range []string{path, path + "-wal", path + "-shm"} {
			os.Remove(f)
		}
	}
	close(stop)
	wg.Wait()
	if writeErr != nil {
		t.Fatalf("writer: %v", writeErr)
	}
	if during < copies {
		t.Fatalf("only %d writes committed while backups ran: the test proves nothing", during)
	}
	if slowest > time.Second {
		t.Errorf("a write took %v during a backup: the backup blocked the writer", slowest)
	}
	t.Logf("%d writes during %d backups, slowest %v", during, copies, slowest)
}

// A relative target starting with "file:" is a plain file name, not an
// SQLite URI: the copy lands at that path, not where the URI points, and
// is not empty.
func TestBackupURILikePath(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, filepath.Join(dir, "live.db"), twoMigrations)
	if err := addChild(t.Context(), s); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{"file:b", "b"} {
		if err := os.Mkdir(filepath.Join(dir, d), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Chdir(dir)
	if err := s.Backup(t.Context(), "file:b/x.db"); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	if stray, _ := os.ReadDir(filepath.Join(dir, "b")); len(stray) != 0 {
		t.Errorf("files written through the URI reading: %v", stray)
	}
	c := openTest(t, filepath.Join(dir, "file:b", "x.db"), twoMigrations)
	if n, kids := counted(t, c); n != 1 || kids != 1 {
		t.Errorf("copy has counter %d, %d children; want 1", n, kids)
	}
}

// A temp file left by a run that was killed (SIGKILL, node crash) is
// replaced by the next run, so stale copies never pile up.
func TestBackupStaleTemp(t *testing.T) {
	dir := t.TempDir()
	s := openTest(t, filepath.Join(dir, "live.db"), twoMigrations)
	stale := filepath.Join(dir, ".b.db.tmp")
	if err := os.WriteFile(stale, []byte("half a copy"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := s.Backup(t.Context(), filepath.Join(dir, "b.db")); err != nil {
		t.Fatalf("Backup: %v", err)
	}
	if tmps := leftovers(t, dir); len(tmps) != 0 {
		t.Errorf("temp files left: %v", tmps)
	}
	c := openTest(t, filepath.Join(dir, "b.db"), twoMigrations)
	if v := userVersion(t, c); v != 2 {
		t.Errorf("copy user_version = %d, want 2", v)
	}
}
