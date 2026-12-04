// Package store is iam's single SQLite database (PRD §7): one file, WAL,
// opened by the server and by CLI commands at the same time.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	_ "modernc.org/sqlite" // registers driver "sqlite"
)

// Every connection gets these settings (PRD §7). temp_store=MEMORY because
// the image has no writable temp directory. _txlock=immediate makes every
// non-read-only BeginTx issue BEGIN IMMEDIATE, so the server and a CLI
// command serialise their writes on the file lock (waiting up to
// busy_timeout) instead of failing with SQLITE_BUSY on a lock upgrade or
// forking the audit chain (PRD §5.8, §12).
//
// cache_size(-1024) caps the page cache at 1 MiB, half SQLite's default,
// for the idle-RAM gate (PRD §9). Reading a year of audit entries (the
// daily full verification, §5.8) fills the cache, and the driver's
// allocator keeps freed pages resident for reuse, so the cap bounds what
// an idle server holds after it (~2 MiB less on a §9-scale DB). The
// working set of ordinary requests at §9 scale is smaller, and a miss is
// a read from the OS page cache.
const dsnOptions = "?_pragma=foreign_keys(1)" +
	"&_pragma=journal_mode(WAL)" +
	"&_pragma=busy_timeout(5000)" +
	"&_pragma=temp_store(MEMORY)" +
	"&_pragma=cache_size(-1024)" +
	"&_txlock=immediate"

//go:embed all:migrations
var embedded embed.FS

// Store is the database handle. It holds no copies of database state:
// another process may write to the same file at any time (PRD §7).
type Store struct {
	db   *sql.DB
	path string // the database file, so Backup can refuse to overwrite it
	// turn hands the one connection to Write, Read and Backup in arrival
	// order (see wait and done). database/sql gives a freed connection to
	// a random waiter, so under load a request could lose that draw again
	// and again: p95 /token was 3–4× its median (PRD §9). The Go runtime
	// queues goroutines blocked sending on a channel and wakes them in
	// order; TestTurnFirstComeFirstServed checks it.
	turn chan struct{}
}

// Open opens (creating if needed) the database at path and applies the
// embedded migrations.
func Open(ctx context.Context, path string) (*Store, error) {
	sub, err := fs.Sub(embedded, "migrations")
	if err != nil {
		return nil, fmt.Errorf("store: %w", err)
	}
	return open(ctx, path, sub)
}

func open(ctx context.Context, path string, migrations fs.FS) (*Store, error) {
	if path == "" {
		return nil, errors.New("store: empty database path")
	}
	// The driver takes everything before the first '?' as the file name.
	if strings.ContainsRune(path, '?') {
		return nil, fmt.Errorf("store: database path %q must not contain '?'", path)
	}
	ms, err := loadMigrations(migrations)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", path+dsnOptions)
	if err != nil {
		return nil, fmt.Errorf("store: open: %w", err)
	}
	// One connection per process: SQLite has one writer anyway, and inside
	// a transaction only the *sql.Tx may be used (calling db.* deadlocks).
	db.SetMaxOpenConns(1)
	s := &Store{db: db, path: path, turn: make(chan struct{}, 1)}
	if err := s.migrate(ctx, ms); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close closes the database.
func (s *Store) Close() error {
	return s.db.Close()
}

// Write runs fn in a write transaction (BEGIN IMMEDIATE) and commits it if
// fn returns nil. fn must use only tx: the pool has one connection, so
// touching the Store from inside fn deadlocks.
func (s *Store) Write(ctx context.Context, fn func(tx *sql.Tx) error) error {
	if err := s.wait(ctx); err != nil {
		return fmt.Errorf("store: begin: %w", err)
	}
	defer s.done()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin: %w", err)
	}
	defer tx.Rollback() // no-op after Commit
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		// When ctx is done, database/sql rolls the transaction back on its
		// own and Commit may report only sql.ErrTxDone. Name the cause, so
		// callers can tell a cancelled write from a failed one (a shutdown
		// during startup, PRD §8).
		if errors.Is(err, sql.ErrTxDone) && ctx.Err() != nil {
			return fmt.Errorf("store: commit: %w: %w", err, ctx.Err())
		}
		return fmt.Errorf("store: commit: %w", err)
	}
	return nil
}

// CheckWritable reports whether a write can be committed now: the readiness
// check (PRD §8). BEGIN IMMEDIATE alone succeeds on a read-only file, and a
// statement that changes nothing never touches the disk, so it rewrites
// user_version with its current value: one page appended to the WAL. That
// fails on a file opened read-only and on a volume that became read-only
// or I/O-failing later. It can't see a disk that is merely almost full, or
// one whose WAL still has reusable space. It waits for the write lock like
// any write, so callers bound it with ctx.
func (s *Store) CheckWritable(ctx context.Context) error {
	return s.Write(ctx, func(tx *sql.Tx) error {
		var v int
		if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
			return fmt.Errorf("store: not writable: %w", err)
		}
		// PRAGMA takes no bound parameters; v is an int read just above.
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", v)); err != nil {
			return fmt.Errorf("store: not writable: %w", err)
		}
		return nil
	})
}

// Backup writes a consistent copy of the database to path with VACUUM
// INTO (PRD §8). VACUUM INTO reads one WAL snapshot and takes no write
// lock, so the server keeps writing meanwhile. The copy is one
// self-contained file in rollback-journal mode; Open switches it back to
// WAL after a restore.
//
// VACUUM INTO refuses a non-empty target, so the copy goes to a temporary
// file (mode 0600) next to path, is synced, and replaces path with a
// rename: a daily job can reuse one file name, and a failed or interrupted
// run leaves the previous copy intact. The temporary name is fixed
// (".<name>.tmp"), so a run that was killed before it could clean up
// leaves at most one stale copy, which the next run replaces. Backup
// refuses a path, or a temporary name, that is this database or its -wal
// or -shm file.
func (s *Store) Backup(ctx context.Context, path string) (err error) {
	// Absolute, because the driver opens files with SQLITE_OPEN_URI: a
	// relative "file:..." name would be parsed as a URI and VACUUM INTO
	// would write somewhere else than the file created here.
	path, err = filepath.Abs(path)
	if err != nil {
		return fmt.Errorf("store: backup: %w", err)
	}
	tmp := filepath.Join(filepath.Dir(path), "."+filepath.Base(path)+".tmp")
	for _, live := range []string{s.path, s.path + "-wal", s.path + "-shm"} {
		for _, p := range []string{path, tmp} {
			if sameFile(p, live) {
				return fmt.Errorf("store: backup: %s is the live database", p)
			}
		}
	}
	if err := os.Remove(tmp); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("store: backup: %w", err)
	}
	f, err := os.OpenFile(tmp, os.O_RDWR|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("store: backup: %w", err)
	}
	f.Close()
	defer func() {
		if err != nil {
			os.Remove(tmp)
		}
	}()
	// Outside a transaction: SQLite can't VACUUM inside one.
	if err := s.wait(ctx); err != nil {
		return fmt.Errorf("store: backup: %w", err)
	}
	_, err = s.db.ExecContext(ctx, "VACUUM INTO ?", tmp)
	s.done()
	if err != nil {
		return fmt.Errorf("store: backup: %w", err)
	}
	if err := syncFile(tmp); err != nil {
		return fmt.Errorf("store: backup: %w", err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("store: backup: %w", err)
	}
	// Make the rename durable. Some filesystems can't sync a directory;
	// the copy itself is already on disk, so that is not an error.
	_ = syncFile(filepath.Dir(path))
	return nil
}

// sameFile reports whether a and b name the same existing file.
func sameFile(a, b string) bool {
	fa, err := os.Stat(a)
	if err != nil {
		return false
	}
	fb, err := os.Stat(b)
	return err == nil && os.SameFile(fa, fb)
}

func syncFile(name string) error {
	f, err := os.Open(name)
	if err != nil {
		return err
	}
	defer f.Close()
	return f.Sync()
}

// wait takes the connection's turn, or returns ctx's error if ctx ends
// first. Every wait that succeeds is paired with one done.
func (s *Store) wait(ctx context.Context) error {
	select {
	case s.turn <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// done gives the turn to the longest waiter.
func (s *Store) done() { <-s.turn }

// Read runs fn in a read-only transaction: one consistent WAL snapshot that
// takes no write lock, so a long read (audit verification, PRD §5.8) never
// blocks writers. The same one-connection rule as Write applies to fn.
func (s *Store) Read(ctx context.Context, fn func(tx *sql.Tx) error) error {
	if err := s.wait(ctx); err != nil {
		return fmt.Errorf("store: begin read: %w", err)
	}
	defer s.done()
	tx, err := s.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return fmt.Errorf("store: begin read: %w", err)
	}
	defer tx.Rollback() // read-only: nothing to commit
	return fn(tx)
}

type migration struct {
	version int
	name    string
	sql     string
}

var migrationName = regexp.MustCompile(`^([0-9]{4})_[a-z0-9_]+\.sql$`)

// loadMigrations reads NNNN_name.sql files from fsys. Versions must run
// 1, 2, 3, ... without gaps; dot-files are ignored.
func loadMigrations(fsys fs.FS) ([]migration, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("store: read migrations: %w", err)
	}
	var ms []migration
	for _, e := range entries { // sorted by name
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		m := migrationName.FindStringSubmatch(name)
		if m == nil || e.IsDir() {
			return nil, fmt.Errorf("store: migration %q: name must match NNNN_name.sql", name)
		}
		v, _ := strconv.Atoi(m[1])
		if v != len(ms)+1 {
			return nil, fmt.Errorf("store: migration %q: want version %04d", name, len(ms)+1)
		}
		b, err := fs.ReadFile(fsys, name)
		if err != nil {
			return nil, fmt.Errorf("store: read migration %q: %w", name, err)
		}
		ms = append(ms, migration{version: v, name: name, sql: string(b)})
	}
	return ms, nil
}

// migrate applies the migrations newer than PRAGMA user_version in one
// write transaction, so a concurrent process either sees all of them or
// waits. Migrations are forward-only: a database newer than this binary is
// refused rather than touched.
//
// The version is first checked in a read transaction, so opening an
// up-to-date database takes no write lock: a CLI command doesn't queue
// behind the server's writes just to open the file, and a database that
// became read-only still opens, letting `serve` report it on /readyz
// (PRD §8) instead of exiting.
func (s *Store) migrate(ctx context.Context, ms []migration) error {
	var current int
	err := s.Read(ctx, func(tx *sql.Tx) error {
		var err error
		current, err = schemaVersion(ctx, tx, len(ms))
		return err
	})
	if err != nil || current == len(ms) {
		return err
	}
	return s.Write(ctx, func(tx *sql.Tx) error {
		// Re-read under the write lock: another process may have migrated.
		current, err := schemaVersion(ctx, tx, len(ms))
		if err != nil {
			return err
		}
		for _, m := range ms[current:] {
			if _, err := tx.ExecContext(ctx, m.sql); err != nil {
				return fmt.Errorf("store: migration %s: %w", m.name, err)
			}
		}
		if current == len(ms) {
			return nil
		}
		// PRAGMA takes no bound parameters; len(ms) is an int we control.
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", len(ms))); err != nil {
			return fmt.Errorf("store: set schema version: %w", err)
		}
		return nil
	})
}

// schemaVersion reads PRAGMA user_version and refuses a database newer than
// the latest migration this binary knows.
func schemaVersion(ctx context.Context, tx *sql.Tx, latest int) (int, error) {
	var v int
	if err := tx.QueryRowContext(ctx, "PRAGMA user_version").Scan(&v); err != nil {
		return 0, fmt.Errorf("store: read schema version: %w", err)
	}
	if v > latest {
		return 0, fmt.Errorf("store: database schema version %d is newer than this binary (%d)", v, latest)
	}
	return v, nil
}
