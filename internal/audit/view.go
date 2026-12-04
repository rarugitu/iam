package audit

import (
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
	Head     int64       // sequence number of the newest entry; 0 when the log is empty
	HeadHash []byte      // its hash, to compare with the slog witness copy
	Broken   *ChainError // the first bad entry; nil when entries 1..Head verify
}

// Check verifies the whole chain, from entry 1 to the newest entry when
// the check starts. Entries appended meanwhile are left for the next
// check. What it cannot detect is in Verify's comment.
func (l *Log) Check(ctx context.Context, s *store.Store) (Status, error) {
	var st Status
	err := s.Read(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx,
			`SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&st.Head, &st.HeadHash)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil {
		return Status{}, fmt.Errorf("audit: check: %w", err)
	}
	if st.Head == 0 {
		return st, nil
	}
	err = l.Verify(ctx, s, 1, st.Head)
	if ce, ok := errors.AsType[*ChainError](err); ok {
		st.Broken = ce
		return st, nil
	}
	return st, err
}
