package audit

import (
	"context"
	"crypto/hmac"
	"database/sql"
	"errors"
	"fmt"

	"github.com/rarugitu/iam/internal/store"
)

// What the admin audit viewer reads (PRD §5.7, §5.8): pages of entries,
// newest first, and the chain's verification status.

// Listed is an entry as the viewer shows it. ActorName and TargetName are
// the usernames of the users the actor and target name, "" when the
// actor or target isn't a user or the user has since been deleted.
type Listed struct {
	Entry
	ActorName  string
	TargetName string
}

// userTargets matches the actions whose target is a user's sub (the
// others name a client or a key ID). A client_id may look like a sub, so
// the target is resolved to a username only for these actions.
const userTargets = `(a.action GLOB 'user.*' OR a.action GLOB 'passkey.*' OR a.action GLOB 'login.*'
	OR a.action GLOB 'session.*' OR a.action GLOB 'link.*' OR a.action IN ('role.granted', 'role.revoked'))`

// List returns up to limit entries with seq < before, newest first;
// before <= 0 starts at the newest entry. Paging by sequence number keeps
// pages stable while entries are appended.
func List(ctx context.Context, tx *sql.Tx, before int64, limit int) ([]Listed, error) {
	if before <= 0 {
		before = 1<<63 - 1
	}
	rows, err := tx.QueryContext(ctx,
		`SELECT a.seq, a.time, a.actor, a.action, a.target, a.client_ip, a.details, a.prev_hash, a.hash,
		        COALESCE(ua.username, ''), COALESCE(ut.username, '')
		 FROM audit_log a
		 LEFT JOIN users ua ON ua.sub = a.actor
		 LEFT JOIN users ut ON ut.sub = a.target AND `+userTargets+`
		 WHERE a.seq < ? ORDER BY a.seq DESC LIMIT ?`, before, limit)
	if err != nil {
		return nil, fmt.Errorf("audit: list: %w", err)
	}
	defer rows.Close()
	var out []Listed
	for rows.Next() {
		var e Listed
		if err := rows.Scan(&e.Seq, &e.Time, &e.Actor, &e.Action, &e.Target, &e.ClientIP, &e.Details,
			&e.PrevHash, &e.Hash, &e.ActorName, &e.TargetName); err != nil {
			return nil, fmt.Errorf("audit: list: %w", err)
		}
		out = append(out, e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("audit: list: %w", err)
	}
	return out, nil
}

// Status is the result of verifying the chain up to its newest entry.
type Status struct {
	// First is where verification starts: 1, the entry after the last
	// pruned entry, or the audit.rekeyed entry.
	First    int64
	Head     int64       // sequence number of the newest entry; 0 when the log is empty
	HeadHash []byte      // its hash, to compare with the slog witness copy
	Broken   *ChainError // the first bad entry; nil when entries First..Head verify
	// Rekeyed is the last entry written under a replaced master key when
	// verification starts at an audit.rekeyed entry (First-1), else 0.
	// Entries up to it that pruning hasn't deleted yet can't be verified.
	Rekeyed int64
}

// checkpoint is the newest entry this process has verified, with its
// hash (PRD §5.8: verification is incremental from the last verified
// checkpoint). Like the witness cursor it is not a copy of database
// state: Check rereads the entry. In a running server a verified entry is
// never legitimately removed or changed (pruning keeps the newest entry
// and Prune moves the checkpoint to it first; a restore needs the server
// stopped, PRD §8), so when the entry is gone, past the head or has
// another hash, every check reports it, and the checkpoint stays until
// the process ends. A new process starts with none and verifies in full.
type checkpoint struct {
	// sem serializes checks and pruning, so a check never sees a prune
	// half done; a waiting request gives up when its context ends.
	sem  chan struct{}
	seq  int64 // 0: none
	hash []byte
	// failed is set when a check found a break: later checks verify in
	// full until one passes, so a break among entries verified before the
	// checkpoint keeps showing.
	failed bool
}

// errReplaced is the reason a check gives when the checkpoint's entry was
// removed or replaced.
const errReplaced = "an entry iam verified was removed or replaced"

func (c *checkpoint) lock(ctx context.Context) error {
	select {
	case c.sem <- struct{}{}:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("audit: %w", context.Cause(ctx))
	}
}

func (c *checkpoint) unlock() { <-c.sem }

// Check verifies the chain up to the newest entry when the check starts;
// entries appended meanwhile are left for the next check. It starts after
// the last entry this process verified, or, without one, at the anchor
// (see readAnchor; entry 1 before any pruning or re-keying). Entries verified before are not
// read again, but they are counted, so a deleted entry still shows at
// once; a changed one shows only in the next full verification, which
// Prune runs daily. The last verified entry itself is reread: removing or
// replacing it (truncating the newest entries, with or without appending
// others) shows at once, and keeps showing until the process ends. What
// verification can't detect at all is in Verify's comment.
func (l *Log) Check(ctx context.Context, s *store.Store) (Status, error) {
	if err := l.cp.lock(ctx); err != nil {
		return Status{}, err
	}
	defer l.cp.unlock()
	return l.check(ctx, s, false)
}

// check is Check with l.cp locked; full ignores the checkpoint as a
// starting point and verifies everything from the anchor, but still
// reports a removed or replaced checkpoint entry, so a full check (as
// Prune runs) can't move the checkpoint past the evidence.
func (l *Log) check(ctx context.Context, s *store.Store, full bool) (Status, error) {
	st, err := l.verifyChain(ctx, s, full || l.cp.failed)
	if err != nil {
		return Status{}, err
	}
	if st.Broken != nil {
		l.cp.failed = true
		return st, nil
	}
	l.cp.seq, l.cp.hash, l.cp.failed = st.Head, st.HeadHash, false
	return st, nil
}

// verifyChain is check without updating the checkpoint.
func (l *Log) verifyChain(ctx context.Context, s *store.Store, full bool) (Status, error) {
	var (
		st     Status
		start  anchor
		minSeq int64
		count  int64
		cpOK   bool // the checkpoint entry is still the one verified
	)
	err := s.Read(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx,
			`SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&st.Head, &st.HeadHash)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return err
		}
		if l.cp.seq > 0 {
			if cpOK, err = l.sameEntry(ctx, tx, l.cp.seq, l.cp.hash); err != nil {
				return err
			}
		}
		if start, err = l.readAnchor(ctx, tx); err != nil {
			return err
		}
		// A deleted entry anywhere after the anchor shows in the count,
		// without verifying. Entries up to a rekeyed anchor can't be
		// verified, so they aren't counted.
		return tx.QueryRowContext(ctx, `SELECT MIN(seq), COUNT(*) FILTER (WHERE seq > ?) FROM audit_log`, start.seq).
			Scan(&minSeq, &count)
	})
	if ce, ok := errors.AsType[*ChainError](err); ok {
		st.Broken = ce
		return st, nil
	}
	if err != nil {
		return Status{}, fmt.Errorf("audit: check: %w", err)
	}
	if l.cp.seq > 0 && !cpOK {
		st.Broken = &ChainError{Seq: l.cp.seq, Reason: errReplaced}
		if st.Head > 0 {
			st.First = start.seq + 1
			if start.rekeyed {
				st.Rekeyed = start.seq
			}
		}
		return st, nil
	}
	if st.Head == 0 {
		return st, nil
	}
	st.First = start.seq + 1
	if start.rekeyed {
		st.Rekeyed = start.seq
	}
	if minSeq <= start.deleted {
		// Pruning deletes these in the same transaction that appends
		// the anchor, so they were written afterwards.
		st.Broken = &ChainError{Seq: minSeq, Reason: "present although an earlier audit.pruned entry deleted it"}
		return st, nil
	}
	from, prev := st.First, start.hash
	if !full && count == st.Head-start.seq && l.cp.seq > start.seq {
		from, prev = l.cp.seq+1, l.cp.hash
	}
	for lo := from; lo <= st.Head; lo += verifyChunk {
		hi := min(lo+verifyChunk-1, st.Head)
		if prev, err = l.verifyRange(ctx, s, lo, hi, prev); err != nil {
			if ce, ok := errors.AsType[*ChainError](err); ok {
				st.Broken = ce
				return st, nil
			}
			return Status{}, err
		}
	}
	return st, nil
}

// sameEntry reports whether entry seq is there with the given hash, both
// stored and recomputed: a replacement entry given a copy of the old hash
// doesn't verify, and the entries appended after it would link to the
// copy, so comparing the stored hash alone would miss it.
func (l *Log) sameEntry(ctx context.Context, tx *sql.Tx, seq int64, hash []byte) (bool, error) {
	rows, err := tx.QueryContext(ctx, `SELECT `+entryColumns+` FROM audit_log WHERE seq = ?`, seq)
	if err != nil {
		return false, err
	}
	defer rows.Close()
	if !rows.Next() {
		return false, rows.Err()
	}
	e, err := scanEntry(rows)
	if err != nil {
		return false, err
	}
	return hmac.Equal(e.Hash, hash) && hmac.Equal(l.mac(e), hash), nil
}
