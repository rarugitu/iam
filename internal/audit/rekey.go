package audit

import (
	"context"
	"crypto/hmac"
	"errors"
	"fmt"
)

// Re-keying (PRD §5.8, §8): after the master key is lost or replaced, the
// entries written so far no longer verify. `iam keys rotate --emergency`
// then appends an audit.rekeyed anchor, recording the last entry written
// under the replaced key and its stored hash, so the entries after it
// verify and pruning keeps running. The older entries can't be verified;
// pruning deletes them by age.

// ActionRekeyed is the re-keying anchor's action.
const ActionRekeyed = "audit.rekeyed"

// Rekeying is what Rekey did.
type Rekeying struct {
	// Last is the newest entry, written under a replaced master key, that
	// the appended audit.rekeyed anchor names; 0 when none was appended.
	Last int64
	// Changed is set when the newest entry doesn't verify but this older
	// one does: the log was changed, not re-keyed, so no anchor was
	// appended and verification keeps reporting the change.
	Changed int64
	// NotReplaced is set when no entry verifies although the caller found
	// no sign of a replaced master key: every entry was changed, so no
	// anchor was appended.
	NotReplaced bool
}

// Rekey appends an audit.rekeyed anchor by `by` when the master key was
// replaced and no stored entry verifies under it. keyReplaced is the
// caller's independent evidence of the replacement: the stored signing
// keys don't open under this master key. Without it, an attacker who
// can write the database but lacks the key could change every entry
// and wait for an emergency rotation (say, for a leaked signing key) to
// anchor over the change. An empty log, or a newest entry that verifies
// (an emergency rotation under an unchanged key), gets none; so does a
// newest entry that doesn't verify while an older one does, since only
// a change to the log does that, and an anchor would hide it. Entries
// are checked newest first, so the usual cases read one entry; after a
// key change every entry is read. Call it before appending anything
// else in tx, in the transaction of the emergency rotation it belongs
// to.
func (tx *Tx) Rekey(ctx context.Context, by Actor, keyReplaced bool) (Rekeying, error) {
	head, changed, err := tx.newestVerifying(ctx)
	if err != nil || head == nil || changed != 0 {
		return Rekeying{Changed: changed}, err
	}
	if !keyReplaced {
		return Rekeying{NotReplaced: true}, nil
	}
	if err := tx.Record(ctx, by, ActionRekeyed, "", fmt.Sprintf(anchorFormat, head.Seq, head.Hash)); err != nil {
		return Rekeying{}, err
	}
	return Rekeying{Last: head.Seq}, nil
}

// newestVerifying returns the newest entry when no entry verifies under
// this master key; nil when the log is empty or the newest entry verifies;
// and, as changed, the newest entry that verifies when an older one does.
func (tx *Tx) newestVerifying(ctx context.Context) (head *Entry, changed int64, err error) {
	rows, err := tx.QueryContext(ctx, `SELECT `+entryColumns+` FROM audit_log ORDER BY seq DESC`)
	if err != nil {
		return nil, 0, fmt.Errorf("audit: rekey: %w", err)
	}
	defer func() {
		if cerr := errors.Join(rows.Err(), rows.Close()); cerr != nil && err == nil {
			head, changed, err = nil, 0, fmt.Errorf("audit: rekey: %w", cerr)
		}
	}()
	for rows.Next() {
		e, err := scanEntry(rows)
		if err != nil {
			return nil, 0, fmt.Errorf("audit: rekey: %w", err)
		}
		verifies := hmac.Equal(e.Hash, tx.log.mac(e))
		switch {
		case verifies && head == nil:
			return nil, 0, nil
		case verifies:
			return nil, e.Seq, nil
		case head == nil:
			head = &e
		}
	}
	return head, 0, nil
}
