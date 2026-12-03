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
const dsnOptions = "?_pragma=foreign_keys(1)" +
	"&_pragma=journal_mode(WAL)" +
	"&_pragma=busy_timeout(5000)" +
	"&_pragma=temp_store(MEMORY)" +
	"&_txlock=immediate"

//go:embed all:migrations
var embedded embed.FS

// Store is the database handle. It holds no copies of database state:
// another process may write to the same file at any time (PRD §7).
type Store struct {
	db *sql.DB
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
	s := &Store{db: db}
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
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("store: begin: %w", err)
	}
	defer tx.Rollback() // no-op after Commit
	if err := fn(tx); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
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

// Read runs fn in a read-only transaction: one consistent WAL snapshot that
// takes no write lock, so a long read (audit verification, PRD §5.8) never
// blocks writers. The same one-connection rule as Write applies to fn.
func (s *Store) Read(ctx context.Context, fn func(tx *sql.Tx) error) error {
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
