package audit

import (
	"bytes"
	"context"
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
	First    int64       // the oldest entry kept: 1, or the one after the last pruned entry
	Head     int64       // sequence number of the newest entry; 0 when the log is empty
	HeadHash []byte      // its hash, to compare with the slog witness copy
	Broken   *ChainError // the first bad entry; nil when entries First..Head verify
}

// checkpoint is the newest entry this process has verified, with its
// hash (PRD §5.8: verification is incremental from the last verified
// checkpoint). Like the witness cursor it is not a copy of database
// state: Check rereads the entry and starts over from the anchor when
// it is gone or its hash changed, as after a restore or another
// process's rewrite. A new process starts with none and verifies in full.
type checkpoint struct {
	// sem serializes checks and pruning, so a check never sees a prune
	// half done; a waiting request gives up when its context ends.
	sem  chan struct{}
	seq  int64 // 0: none
	hash []byte
}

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
// the last entry this process verified, or, without one, at the pruning
// anchor (entry 1 before any pruning). Entries verified before are not
// read again, but they are counted, so a deleted entry still shows at
// once; a changed one shows only in the next full verification, which
// Prune runs daily. What verification can't detect at all is in
// Verify's comment.
func (l *Log) Check(ctx context.Context, s *store.Store) (Status, error) {
	if err := l.cp.lock(ctx); err != nil {
		return Status{}, err
	}
	defer l.cp.unlock()
	return l.check(ctx, s, false)
}

// check is Check with l.cp locked; full ignores the checkpoint and
// verifies everything from the anchor.
func (l *Log) check(ctx context.Context, s *store.Store, full bool) (Status, error) {
	var (
		st     Status
		start  anchor
		minSeq int64
		cpHash []byte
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
		if start, err = l.readAnchor(ctx, tx); err != nil {
			return err
		}
		// A deleted entry anywhere shows in the count, without verifying.
		var count int64
		if err := tx.QueryRowContext(ctx, `SELECT MIN(seq), COUNT(*) FROM audit_log`).Scan(&minSeq, &count); err != nil {
			return err
		}
		if !full && count == st.Head-start.seq && l.cp.seq > start.seq && l.cp.seq <= st.Head {
			err := tx.QueryRowContext(ctx, `SELECT hash FROM audit_log WHERE seq = ?`, l.cp.seq).Scan(&cpHash)
			if errors.Is(err, sql.ErrNoRows) {
				return nil // a missing entry: verify from the anchor, which reports it
			}
			return err
		}
		return nil
	})
	if ce, ok := errors.AsType[*ChainError](err); ok {
		l.cp.seq, l.cp.hash = 0, nil
		st.Broken = ce
		return st, nil
	}
	if err != nil {
		return Status{}, fmt.Errorf("audit: check: %w", err)
	}
	if st.Head == 0 {
		l.cp.seq, l.cp.hash = 0, nil
		return st, nil
	}
	st.First = start.seq + 1
	if minSeq < st.First {
		// Pruning deletes these in the same transaction that appends
		// the anchor, so they were written afterwards.
		l.cp.seq, l.cp.hash = 0, nil
		st.Broken = &ChainError{Seq: minSeq, Reason: "present although an earlier audit.pruned entry deleted it"}
		return st, nil
	}
	from, prev := st.First, start.hash
	if cpHash != nil && bytes.Equal(cpHash, l.cp.hash) {
		from, prev = l.cp.seq+1, l.cp.hash
	}
	for lo := from; lo <= st.Head; lo += verifyChunk {
		hi := min(lo+verifyChunk-1, st.Head)
		if prev, err = l.verifyRange(ctx, s, lo, hi, prev); err != nil {
			l.cp.seq, l.cp.hash = 0, nil
			if ce, ok := errors.AsType[*ChainError](err); ok {
				st.Broken = ce
				return st, nil
			}
			return Status{}, err
		}
	}
	l.cp.seq, l.cp.hash = st.Head, st.HeadHash
	return st, nil
}
