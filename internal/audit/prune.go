package audit

import (
	"bytes"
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
// number and hash. Verification starts from that anchor, or from a newer
// audit.rekeyed one (see Tx.Rekey).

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

// anchor is where verification starts: it covers the entries after seq,
// the first of them linking to hash. Before any anchor, seq is 0 and hash
// the genesis value.
type anchor struct {
	seq  int64
	hash []byte
	// deleted is the last entry pruning deleted; entries up to it must be
	// absent. Equal to seq when the start is an audit.pruned anchor.
	deleted int64
	// rekeyed: seq is the last entry written under a replaced master key
	// (an audit.rekeyed anchor). Entries deleted+1..seq may still be there,
	// but they can't be verified.
	rekeyed bool
	// at is the anchor entry's own time, which its hash covers. Entries up
	// to seq of a rekeyed anchor were written no later than that, whatever
	// their unverifiable stored time says.
	at int64
}

const anchorFormat = "last_seq=%d last_hash=%x"

// Each anchor kind is looked up with its own literal action, so that the
// partial indexes audit_log_pruned and audit_log_rekeyed serve them.
const (
	newestRekeyed = `SELECT ` + entryColumns + ` FROM audit_log
		WHERE action = 'audit.rekeyed' ORDER BY seq DESC LIMIT 1`
	newestPrunedAfter = `SELECT ` + entryColumns + ` FROM audit_log
		WHERE action = 'audit.pruned' AND seq > ? ORDER BY seq DESC LIMIT 1`
)

// readAnchor finds where verification starts (PRD §5.8): after the newest
// audit.rekeyed entry's last entry, unless an audit.pruned entry written
// after it deleted at least that far; then, as without a rekeyed anchor,
// after the newest audit.pruned entry's last entry. audit.pruned entries
// older than the newest audit.rekeyed one were written under the replaced
// key and are not read.
//
// Each anchor used must be one iam wrote: its own hash must recompute
// under this master key. Checks that start after the checkpoint never
// reread the anchor as part of a range, so without this, an already-
// verified entry rewritten into an anchor (or the real anchor's last_seq
// moved up) would hide entries deleted below it, or entries written after
// it. That a pruned anchor's prev_hash links to the entry before it is
// left to the range verification. A malformed or forged anchor is a
// *ChainError.
func (l *Log) readAnchor(ctx context.Context, tx *sql.Tx) (anchor, error) {
	k, kSeq, err := l.anchorEntry(ctx, tx, newestRekeyed)
	if err != nil {
		return anchor{}, err
	}
	p, _, err := l.anchorEntry(ctx, tx, newestPrunedAfter, kSeq)
	if err != nil {
		return anchor{}, err
	}
	if p != nil {
		p.deleted = p.seq
	}
	switch {
	case k != nil && (p == nil || p.seq < k.seq):
		k.rekeyed = true
		if p != nil {
			k.deleted = p.seq
		}
		return *k, nil
	case p != nil:
		return *p, nil
	}
	return anchor{seq: 0, hash: genesis()}, nil
}

// anchorEntry reads the anchor entry query selects, checks its hash and
// parses its details. It returns nil and 0 when there is none, else the
// anchor and the anchor entry's own sequence number. An audit.rekeyed
// entry is appended right after the entry it names (Tx.Rekey), so it
// must name the entry before it and that entry's hash, which its own
// prev_hash holds.
func (l *Log) anchorEntry(ctx context.Context, tx *sql.Tx, query string, args ...any) (*anchor, int64, error) {
	rows, err := tx.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	if !rows.Next() {
		return nil, 0, rows.Err()
	}
	e, err := scanEntry(rows)
	if err != nil {
		return nil, 0, err
	}
	if !hmac.Equal(e.Hash, l.mac(e)) {
		return nil, 0, &ChainError{Seq: e.Seq, Reason: "hash does not match the entry"}
	}
	a := anchor{at: e.Time}
	if _, err := fmt.Sscanf(e.Details, anchorFormat, &a.seq, &a.hash); err != nil ||
		a.seq < 1 || a.seq >= e.Seq || len(a.hash) != hashSize ||
		fmt.Sprintf(anchorFormat, a.seq, a.hash) != e.Details ||
		(e.Action == ActionRekeyed && (a.seq != e.Seq-1 || !bytes.Equal(a.hash, e.PrevHash))) {
		return nil, 0, &ChainError{Seq: e.Seq, Reason: "malformed " + e.Action + " entry"}
	}
	return &a, e.Seq, nil
}

// Prune verifies the whole chain from the anchor and, if it is intact,
// deletes the entries older than Retention, at most pruneBatch per
// transaction, each transaction appending an audit.pruned entry by
// ActorSystem. It returns how many entries it deleted. A broken chain
// returns ErrChainBroken, wrapping the *ChainError, and deletes nothing.
//
// Only verified entries are deleted (and, after a re-keying, the entries
// written under the replaced key, which can't be), and never the newest
// one, nor the newest one the witness has emitted: the witness checks that entry is
// still there (see catchUp). An entry is deleted only if it and every
// entry before it are older than Retention, so a clock that went back
// keeps entries longer rather than shorter. An entry below a rekeyed
// anchor counts as old once the anchor is, whatever its stored time.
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
// below keep, oldest first, and appends their anchor. It returns how many
// it deleted. Prune verified the chain just before, so the oldest entry
// is the one after the last pruned entry, or, after a re-keying, possibly
// an older entry that can't be verified; those are deleted by age like
// the others (PRD §5.8), but their stored time can't be trusted either:
// one set to 2100 would stop pruning for good. Their age is the earlier
// of the stored time and the rekeyed anchor entry's.
func pruneBatchTx(ctx context.Context, tx *Tx, cutoff, keep int64) (int64, error) {
	a, err := tx.log.readAnchor(ctx, tx.Tx)
	if err != nil {
		return 0, err
	}
	var unverified int64 // entries up to it can't be verified
	if a.rekeyed && a.at < cutoff {
		unverified = a.seq
	}
	var below int64 // the entry before the oldest one
	if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MIN(seq), 1) - 1 FROM audit_log`).Scan(&below); err != nil {
		return 0, fmt.Errorf("audit: prune: %w", err)
	}
	// The first entry of this batch that is not old enough; past the
	// batch, every entry in it is. Unverifiable entries are old enough
	// once the rekeyed anchor is. A primary-key range, so the write lock
	// isn't held for a scan of the whole log.
	batchEnd := below + pruneBatch
	var young int64
	if err := tx.QueryRowContext(ctx,
		`SELECT COALESCE(MIN(seq), ? + 1) FROM audit_log WHERE seq > ? AND seq <= ? AND time >= ?`,
		batchEnd, max(below, unverified), batchEnd, cutoff).Scan(&young); err != nil {
		return 0, fmt.Errorf("audit: prune: %w", err)
	}
	// The newest entry up to that point: entries written under a replaced
	// key may have gaps, which nothing can verify.
	var last int64
	var hash []byte
	err = tx.QueryRowContext(ctx, `SELECT seq, hash FROM audit_log WHERE seq > ? AND seq <= ? ORDER BY seq DESC LIMIT 1`,
		below, min(young-1, keep-1, batchEnd)).Scan(&last, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	if err != nil {
		return 0, fmt.Errorf("audit: prune: %w", err)
	}
	// The pruned anchor takes over from a rekeyed one once it reaches the
	// rekeyed anchor's last entry; that entry can't be verified, so its
	// stored hash may have been changed: record the one the rekeyed
	// anchor holds, which the entry after it links to.
	if a.rekeyed && last == a.seq {
		hash = a.hash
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
