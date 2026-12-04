package audit

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/rarugitu/iam/internal/store"
)

// WitnessPoll is how often `iam serve` looks for entries that another
// process (a CLI command run via `kubectl exec`) appended.
const WitnessPoll = 2 * time.Second

// witnessBatch bounds how many entries one catch-up query loads.
const witnessBatch = 500

// cursor is where the server's witness stands: the last entry it emitted.
// It is not a copy of database state; entries are always read back from
// the database.
type cursor struct {
	s        *store.Store
	mu       sync.Mutex // serializes catch-ups so entries are emitted once, in order
	last     int64      // 0 before the first entry
	lastHash []byte
}

// Witness makes l emit to its logger every entry appended to s's chain by
// any process, not only the entries l appends itself (PRD §5.8 Witness).
// CLI commands run via `kubectl exec`, so their own slog copy reaches only
// the operator's terminal; the server's copy reaches the container log.
//
// It emits the current chain head at once, so each start records the head
// (entries appended while no server ran are covered by its hash chain).
// After that, l.Write emits every entry above the last one emitted, and a
// poll every `every` does the same for entries other processes append.
// The poll runs until stop, not until ctx ends: a server draining requests
// after SIGTERM still witnesses CLI writes. stop ends the poll after a
// final catch-up; call it before closing s.
//
// Call Witness before l is shared: it is not safe to call concurrently
// with Write.
func (l *Log) Witness(ctx context.Context, s *store.Store, every time.Duration) (stop func(), err error) {
	if l.w != nil {
		return nil, errors.New("audit: witness already started")
	}
	if every <= 0 {
		return nil, fmt.Errorf("audit: witness poll interval %v", every)
	}
	var head []Entry
	err = s.Read(ctx, func(tx *sql.Tx) error {
		head, err = readHead(ctx, tx)
		return err
	})
	if err != nil {
		return nil, fmt.Errorf("audit: witness: read chain head: %w", err)
	}
	w := &cursor{s: s}
	for _, e := range head {
		l.emit(ctx, e)
		w.last, w.lastHash = e.Seq, e.Hash
	}
	l.w = w

	pollCtx := context.WithoutCancel(ctx)
	quit := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(every)
		defer t.Stop()
		for {
			select {
			case <-quit:
				l.catchUp(pollCtx)
				return
			case <-t.C:
				l.catchUp(pollCtx)
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { close(quit); <-done }) }, nil
}

// catchUp emits, in sequence order, every entry above the last one emitted.
// A read error is logged and retried on the next call or poll.
//
// It first checks that the last emitted entry is still there with the same
// hash. If it is not, the newest entries were deleted, replaced or rolled
// back: catchUp logs an error and emits what the database holds now from
// that point on (or, if the chain got shorter, its new head), so the log
// shows both versions.
func (l *Log) catchUp(ctx context.Context) {
	w := l.w
	w.mu.Lock()
	defer w.mu.Unlock()
	for {
		var batch []Entry
		full := false
		err := w.s.Read(ctx, func(tx *sql.Tx) error {
			// seq >= last re-reads the last emitted entry to check it.
			rows, err := tx.QueryContext(ctx,
				`SELECT `+entryColumns+` FROM audit_log WHERE seq >= ? ORDER BY seq LIMIT ?`,
				w.last, witnessBatch)
			if err != nil {
				return err
			}
			defer rows.Close()
			for rows.Next() {
				e, err := scanEntry(rows)
				if err != nil {
					return err
				}
				batch = append(batch, e)
			}
			if err := rows.Err(); err != nil {
				return err
			}
			full = len(batch) == witnessBatch
			if len(batch) == 0 && w.last > 0 {
				batch, err = readHead(ctx, tx) // the chain is now shorter
			}
			return err
		})
		if err != nil {
			l.logger.LogAttrs(ctx, slog.LevelError, "audit witness: read entries",
				slog.Int64("last_witnessed_seq", w.last), slog.String("error", err.Error()))
			return
		}
		if w.last > 0 {
			if len(batch) > 0 && batch[0].Seq == w.last && bytes.Equal(batch[0].Hash, w.lastHash) {
				batch = batch[1:]
			} else {
				l.logger.LogAttrs(ctx, slog.LevelError, "audit witness: last witnessed entry changed or is gone",
					slog.Int64("last_witnessed_seq", w.last),
					slog.String("last_witnessed_hash", hex.EncodeToString(w.lastHash)))
				w.last, w.lastHash = 0, nil // the batch, if any, sets the new position
			}
		}
		for _, e := range batch {
			l.emit(ctx, e)
			w.last, w.lastHash = e.Seq, e.Hash
		}
		if !full {
			return
		}
	}
}

// readHead returns the newest entry, or none for an empty chain.
func readHead(ctx context.Context, tx *sql.Tx) ([]Entry, error) {
	rows, err := tx.QueryContext(ctx, `SELECT `+entryColumns+` FROM audit_log ORDER BY seq DESC LIMIT 1`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Entry
	for rows.Next() {
		e, err := scanEntry(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}
