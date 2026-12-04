package audit

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/rarugitu/iam/internal/store"
)

// Retention and pruning (PRD §5.8): entries older than a year are deleted,
// and an audit.pruned entry records the last deleted entry's sequence
// number and hash. Verification starts from that anchor.

const (
	// Retention is how long entries are kept.
	Retention = 365 * 24 * time.Hour
	// PruneInterval is how often `iam serve` prunes.
	PruneInterval = 24 * time.Hour
	// ActionPruned is the anchor entry's action.
	ActionPruned = "audit.pruned"
	// pruneBatch bounds the entries one pruning transaction deletes, so a
	// backlog (a server that was down, the first prune of an old log)
	// doesn't hold the write lock for long. Each batch is its own
	// transaction with its own anchor.
	pruneBatch = 10000
)

// ErrChainBroken is returned by Prune when the chain doesn't verify:
// nothing is pruned, so the evidence stays.
var ErrChainBroken = errors.New("audit: chain does not verify, nothing pruned")

// anchor is where verification starts: the last pruned entry's sequence
// number and hash, or 0 and the genesis value before any pruning.
type anchor struct {
	seq  int64
	hash []byte
}

const anchorFormat = "last_seq=%d last_hash=%x"

// readAnchor reads the newest audit.pruned entry and checks that iam
// wrote it: its own hash must recompute under this master key. Checks
// that start after the checkpoint never reread the anchor as part of a
// range, so without this, an already-verified entry rewritten into an
// anchor (or the real anchor's last_seq moved up) would hide entries
// deleted below it. That the anchor's prev_hash links to the entry
// before it is left to the range verification. A malformed or forged
// anchor is a *ChainError. The literal action matches the partial index
// audit_log_pruned.
func (l *Log) readAnchor(ctx context.Context, tx *sql.Tx) (anchor, error) {
	rows, err := tx.QueryContext(ctx,
		`SELECT `+entryColumns+` FROM audit_log WHERE action = 'audit.pruned' ORDER BY seq DESC LIMIT 1`)
	if err != nil {
		return anchor{}, err
	}
	defer rows.Close()
	if !rows.Next() {
		return anchor{0, genesis()}, rows.Err()
	}
	e, err := scanEntry(rows)
	if err != nil {
		return anchor{}, err
	}
	if !hmac.Equal(e.Hash, l.mac(e)) {
		return anchor{}, &ChainError{Seq: e.Seq, Reason: "hash does not match the entry"}
	}
	var a anchor
	if _, err := fmt.Sscanf(e.Details, anchorFormat, &a.seq, &a.hash); err != nil ||
		a.seq < 1 || a.seq >= e.Seq || len(a.hash) != hashSize ||
		fmt.Sprintf(anchorFormat, a.seq, a.hash) != e.Details {
		return anchor{}, &ChainError{Seq: e.Seq, Reason: "malformed audit.pruned entry"}
	}
	return a, nil
}

// Prune verifies the whole chain from the anchor and, if it is intact,
// deletes the entries older than Retention, at most pruneBatch per
// transaction, each transaction appending an audit.pruned entry by
// ActorSystem. It returns how many entries it deleted. A broken chain
// returns ErrChainBroken, wrapping the *ChainError, and deletes nothing.
//
// Only verified entries are deleted, and never the newest one, nor the
// newest one the witness has emitted: the witness checks that entry is
// still there (see catchUp). An entry is deleted only if it and every
// entry before it are older than Retention, so a clock that went back
// keeps entries longer rather than shorter.
//
// The full verification also bounds how long a change to an entry Check
// has already verified goes unseen: until the next Prune.
func (l *Log) Prune(ctx context.Context, s *store.Store) (int64, error) {
	// A Check running meanwhile would find entries it was about to read
	// deleted, and report them missing.
	if err := l.cp.lock(ctx); err != nil {
		return 0, err
	}
	defer l.cp.unlock()
	st, err := l.check(ctx, s, true)
	if err != nil {
		return 0, err
	}
	if st.Broken != nil {
		return 0, fmt.Errorf("%w: %w", ErrChainBroken, st.Broken)
	}
	keep := st.Head // the oldest entry that is kept whatever its age
	if w := l.w; w != nil && w.s == s {
		// Witness first, so the entry the witness checks is the head.
		// Outside any transaction: catchUp reads the store.
		l.catchUp(ctx)
		w.mu.Lock()
		keep = min(keep, w.last)
		w.mu.Unlock()
	}
	cutoff := l.now().Add(-Retention).Unix()
	var total int64
	for {
		var n int64
		err := l.Write(ctx, s, func(tx *Tx) error {
			var err error
			n, err = pruneBatchTx(ctx, tx, cutoff, keep)
			return err
		})
		if err != nil {
			return total, err
		}
		if n == 0 {
			return total, nil
		}
		total += n
	}
}

// pruneBatchTx deletes up to pruneBatch entries older than cutoff and
// below keep, and appends their anchor. It returns how many it deleted.
func pruneBatchTx(ctx context.Context, tx *Tx, cutoff, keep int64) (int64, error) {
	a, err := tx.log.readAnchor(ctx, tx.Tx)
	if err != nil {
		return 0, err
	}
	// The first entry of this batch that is not old enough; past the
	// batch, every entry in it is. A primary-key range, so the write lock
	// isn't held for a scan of the whole log.
	batchEnd := a.seq + pruneBatch
	var young int64
	if err := tx.QueryRowContext(ctx,
		`SELECT COALESCE(MIN(seq), ? + 1) FROM audit_log WHERE seq > ? AND seq <= ? AND time >= ?`,
		batchEnd, a.seq, batchEnd, cutoff).Scan(&young); err != nil {
		return 0, fmt.Errorf("audit: prune: %w", err)
	}
	last := min(young-1, keep-1, batchEnd)
	if last <= a.seq {
		return 0, nil
	}
	var hash []byte
	if err := tx.QueryRowContext(ctx, `SELECT hash FROM audit_log WHERE seq = ?`, last).Scan(&hash); err != nil {
		return 0, fmt.Errorf("audit: prune: read entry %d: %w", last, err)
	}
	res, err := tx.ExecContext(ctx, `DELETE FROM audit_log WHERE seq <= ?`, last)
	if err != nil {
		return 0, fmt.Errorf("audit: prune: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("audit: prune: %w", err)
	}
	if _, err := tx.Append(ctx, Event{
		Actor: ActorSystem, Action: ActionPruned, Details: fmt.Sprintf(anchorFormat, last, hash),
	}); err != nil {
		return 0, err
	}
	return n, nil
}
