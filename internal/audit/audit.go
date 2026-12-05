// Package audit is iam's HMAC-chained audit log (PRD §5.8). Every entry's
// hash is HMAC-SHA-256, under a key derived from the master key with HKDF,
// over the entry and the previous entry's hash. Entries are appended inside
// the caller's write transaction (BEGIN IMMEDIATE, so the server and a CLI
// command can't fork the chain) and, once that transaction commits, emitted
// to slog as the independent witness copy. `iam serve` also witnesses the
// entries other processes append (see Witness).
package audit

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"time"
	"uuid"

	"github.com/rarugitu/iam/internal/store"
)

// Actors other than a user's sub (PRD §5.8).
const (
	ActorCLI    = "cli"
	ActorSystem = "system"
)

const (
	hashSize = sha256.Size
	// hkdfInfo binds the derived key to this one use of the master key
	// (which also encrypts the signing keys, PRD §6).
	hkdfInfo = "iam audit-log HMAC-SHA-256 v1"
	// fingerprintInfo derives the master-key fingerprint on every witness
	// line (PRD §5.8 Witness). Its own label keeps it independent of the
	// HMAC key above and the signing-key sealing key (internal/keys), so
	// publishing it reveals neither.
	fingerprintInfo = "iam master-key fingerprint v1"
	fingerprintSize = 16
	// macDomain starts every MAC input so the encoding can change later
	// without ambiguity.
	macDomain = "iam-audit-v1"
)

// genesis returns the prev_hash of the first entry: all zeros.
func genesis() []byte { return make([]byte, hashSize) }

// Event is what a caller records. Target, ClientIP and Details are "" when
// not applicable. ClientIP is r.RemoteAddr as-is (PRD §5.8: Traefik's
// address behind TLS passthrough). Details must never hold codes, tokens,
// session IDs, link tokens or key material (PRD §6).
type Event struct {
	Actor    string // a user's sub, ActorCLI or ActorSystem
	Action   string
	Target   string
	ClientIP string
	Details  string
}

// Actor is who makes a change and from where. Packages that change state
// take one and record it with Tx.Record.
type Actor struct {
	ID       string // a user's sub, ActorCLI or ActorSystem
	ClientIP string // r.RemoteAddr as-is; "" for the CLI and the system
}

// Entry is one stored audit_log row.
type Entry struct {
	Seq      int64
	Time     int64 // unix seconds UTC
	Actor    string
	Action   string
	Target   string
	ClientIP string
	Details  string
	PrevHash []byte
	Hash     []byte
}

// Log appends and verifies entries. It holds no database state: the chain
// head is read inside every append's transaction, because another process
// may have appended since (PRD §7).
type Log struct {
	key    []byte
	fp     string // Fingerprint
	logger *slog.Logger
	now    func() time.Time
	w      *cursor // set by Witness in `iam serve`; nil in the CLI
	cp     checkpoint
}

// New derives the HMAC key from the 32-byte master key. logger receives the
// witness copy of every committed entry.
func New(masterKey []byte, logger *slog.Logger, now func() time.Time) (*Log, error) {
	if len(masterKey) != 32 {
		return nil, fmt.Errorf("audit: master key is %d bytes, want 32", len(masterKey))
	}
	if logger == nil || now == nil {
		return nil, errors.New("audit: logger and clock are required")
	}
	key, err := hkdf.Key(sha256.New, masterKey, nil, hkdfInfo, hashSize)
	if err != nil {
		return nil, fmt.Errorf("audit: derive key: %w", err)
	}
	fp, err := hkdf.Key(sha256.New, masterKey, nil, fingerprintInfo, fingerprintSize)
	if err != nil {
		return nil, fmt.Errorf("audit: derive fingerprint: %w", err)
	}
	return &Log{key: key, fp: hex.EncodeToString(fp), logger: logger, now: now, cp: checkpoint{sem: make(chan struct{}, 1)}}, nil
}

// Tx is a write transaction that can append audit entries. Use the embedded
// *sql.Tx for the change being recorded, so the change and its entry commit
// or roll back together.
type Tx struct {
	*sql.Tx
	log     *Log
	entries []Entry
}

// Write runs fn in a store write transaction (BEGIN IMMEDIATE). If fn and
// the commit succeed, the entries fn appended are emitted to slog; on
// rollback nothing is emitted, so the witness never shows an entry the
// database doesn't have.
func (l *Log) Write(ctx context.Context, s *store.Store, fn func(tx *Tx) error) error {
	var committed []Entry
	err := s.Write(ctx, func(sqlTx *sql.Tx) error {
		tx := &Tx{Tx: sqlTx, log: l}
		if err := fn(tx); err != nil {
			return err
		}
		committed = tx.entries
		return nil
	})
	if err != nil {
		return err
	}
	if l.w != nil && l.w.s == s {
		// Emits the committed entries together with any another process
		// appended before them, in sequence order. The commit already
		// happened, so a cancelled request must not skip it.
		l.catchUp(context.WithoutCancel(ctx))
		return nil
	}
	for _, e := range committed {
		l.emit(ctx, e)
	}
	return nil
}

// Append adds ev to the chain inside tx and returns the stored entry.
func (tx *Tx) Append(ctx context.Context, ev Event) (Entry, error) {
	if err := checkEvent(ev); err != nil {
		return Entry{}, err
	}
	// The write lock is already held (BEGIN IMMEDIATE), so the head can't
	// move between this read and the insert.
	e := Entry{
		Time:     tx.log.now().Unix(),
		Actor:    ev.Actor,
		Action:   ev.Action,
		Target:   ev.Target,
		ClientIP: ev.ClientIP,
		Details:  ev.Details,
	}
	err := tx.QueryRowContext(ctx,
		`SELECT seq, hash FROM audit_log ORDER BY seq DESC LIMIT 1`).Scan(&e.Seq, &e.PrevHash)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		e.Seq, e.PrevHash = 0, genesis()
	case err != nil:
		return Entry{}, fmt.Errorf("audit: read chain head: %w", err)
	}
	e.Seq++
	e.Hash = tx.log.mac(e)
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO audit_log (seq, time, actor, action, target, client_ip, details, prev_hash, hash)
		 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		e.Seq, e.Time, e.Actor, e.Action, e.Target, e.ClientIP, e.Details, e.PrevHash, e.Hash); err != nil {
		return Entry{}, fmt.Errorf("audit: append: %w", err)
	}
	tx.entries = append(tx.entries, e)
	return e, nil
}

// Record appends an entry for an action by `by`.
func (tx *Tx) Record(ctx context.Context, by Actor, action, target, details string) error {
	_, err := tx.Append(ctx, Event{
		Actor: by.ID, Action: action, Target: target, ClientIP: by.ClientIP, Details: details,
	})
	return err
}

func checkEvent(ev Event) error {
	switch {
	case ev.Action == "":
		return errors.New("audit: empty action")
	case ev.Actor == ActorCLI, ev.Actor == ActorSystem:
		return nil
	}
	// Otherwise a user's sub, in the canonical lowercase text form.
	if u, err := uuid.Parse(ev.Actor); err != nil || u.String() != ev.Actor {
		return fmt.Errorf("audit: actor %q is not a sub, %q or %q", ev.Actor, ActorCLI, ActorSystem)
	}
	return nil
}

// mac is HMAC-SHA-256 over an unambiguous encoding of the entry and its
// prev_hash: fixed-width integers and length-prefixed strings.
func (l *Log) mac(e Entry) []byte {
	m := hmac.New(sha256.New, l.key)
	m.Write([]byte(macDomain))
	var n [8]byte
	for _, v := range []int64{e.Seq, e.Time} {
		binary.BigEndian.PutUint64(n[:], uint64(v))
		m.Write(n[:])
	}
	for _, s := range []string{e.Actor, e.Action, e.Target, e.ClientIP, e.Details} {
		binary.BigEndian.PutUint64(n[:], uint64(len(s)))
		m.Write(n[:])
		m.Write([]byte(s))
	}
	m.Write(e.PrevHash)
	return m.Sum(nil)
}

// Fingerprint is the non-secret fingerprint of l's master key: 16 bytes
// derived with HKDF under their own label, in hex. Every witness line
// carries it, so an operator can tell whether the key that wrote an entry's
// line is the one in use now (PRD §5.8 Re-keying).
func (l *Log) Fingerprint() string { return l.fp }

// emit writes e's witness line. master_key_fingerprint is the fingerprint
// of the master key of the process that writes the line; for entries
// `iam serve` witnesses on behalf of a CLI command, that is the server's.
func (l *Log) emit(ctx context.Context, e Entry) {
	l.logger.LogAttrs(ctx, slog.LevelInfo, "audit",
		slog.Int64("seq", e.Seq),
		slog.Int64("time", e.Time),
		slog.String("actor", e.Actor),
		slog.String("action", e.Action),
		slog.String("target", e.Target),
		slog.String("client_ip", e.ClientIP),
		slog.String("details", e.Details),
		slog.String("prev_hash", hex.EncodeToString(e.PrevHash)),
		slog.String("hash", hex.EncodeToString(e.Hash)),
		slog.String("master_key_fingerprint", l.fp),
	)
}

// ChainError reports the first entry that fails verification.
type ChainError struct {
	Seq int64
	// Code names the failure for the admin UI, which says it in the page's
	// language (LANG §5.4); Reason says it in English for the CLI and slog.
	Code   string
	Reason string
}

// Verification failure codes (LANG §5.4). web/src/pages/admin/Audit.tsx
// has text for each; internal/api's TestCodesHaveUIText checks that.
const (
	FailMissing         = "missing"
	FailPrevHash        = "prev_hash_mismatch"
	FailHash            = "hash_mismatch"
	FailMalformedAnchor = "malformed_anchor"
	FailReplaced        = "replaced"
	FailPrunedPresent   = "pruned_present"
)

// chainError reports entry seq failing with code, in English for Error().
// A malformed anchor names its action, so prune.go builds that one itself.
func chainError(seq int64, code string) *ChainError {
	var reason string
	switch code {
	case FailMissing:
		reason = "missing"
	case FailPrevHash:
		reason = "prev_hash does not match the previous entry"
	case FailHash:
		reason = "hash does not match the entry"
	case FailReplaced:
		reason = errReplaced
	case FailPrunedPresent:
		reason = "present although an earlier audit.pruned entry deleted it"
	}
	return &ChainError{Seq: seq, Code: code, Reason: reason}
}

func (e *ChainError) Error() string {
	return fmt.Sprintf("audit: entry %d: %s", e.Seq, e.Reason)
}

// Verify checks entries from..to (inclusive, 1 <= from <= to): every
// sequence number is present, each hash recomputes under this master key,
// and each prev_hash equals the hash of the entry before it (the genesis
// value for entry 1). For from > 1 the entry from-1 must exist to anchor
// the range; its own hash is trusted, being covered by an earlier
// verification. A *ChainError names the first bad entry. Verification
// cannot detect removal of the newest entries beyond to, nor anything done
// with the master key (PRD §5.8).
//
// Entries are read verifyChunk at a time, each chunk in its own read
// transaction, so a long chain doesn't hold the store's one connection
// (internal/store) away from other requests. The hash carried from one
// chunk to the next is the one just verified, not reread.
func (l *Log) Verify(ctx context.Context, s *store.Store, from, to int64) error {
	if from < 1 || to < from {
		return fmt.Errorf("audit: invalid range %d..%d", from, to)
	}
	prev := genesis()
	if from > 1 {
		err := s.Read(ctx, func(tx *sql.Tx) error {
			return tx.QueryRowContext(ctx, `SELECT hash FROM audit_log WHERE seq = ?`, from-1).Scan(&prev)
		})
		if errors.Is(err, sql.ErrNoRows) {
			return chainError(from-1, FailMissing)
		}
		if err != nil {
			return fmt.Errorf("audit: verify: %w", err)
		}
	}
	for lo := from; lo <= to; lo += verifyChunk {
		hi := min(lo+verifyChunk-1, to)
		var err error
		if prev, err = l.verifyRange(ctx, s, lo, hi, prev); err != nil {
			return err
		}
	}
	return nil
}

// verifyChunk is how many entries Verify reads per transaction.
const verifyChunk = 1000

// verifyRange checks entries from..to against prev, the hash of entry
// from-1, and returns the hash of entry to.
func (l *Log) verifyRange(ctx context.Context, s *store.Store, from, to int64, prev []byte) ([]byte, error) {
	err := s.Read(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx,
			`SELECT `+entryColumns+` FROM audit_log WHERE seq BETWEEN ? AND ? ORDER BY seq`, from, to)
		if err != nil {
			return fmt.Errorf("audit: verify: %w", err)
		}
		defer rows.Close()
		want := from
		for rows.Next() {
			e, err := scanEntry(rows)
			if err != nil {
				return fmt.Errorf("audit: verify: %w", err)
			}
			if e.Seq != want {
				return chainError(want, FailMissing)
			}
			if !bytes.Equal(e.PrevHash, prev) {
				return chainError(e.Seq, FailPrevHash)
			}
			if !hmac.Equal(e.Hash, l.mac(e)) {
				return chainError(e.Seq, FailHash)
			}
			prev = e.Hash
			want++
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("audit: verify: %w", err)
		}
		if want <= to {
			return chainError(want, FailMissing)
		}
		return nil
	})
	return prev, err
}

const entryColumns = `seq, time, actor, action, target, client_ip, details, prev_hash, hash`

// scanEntry reads one row selected with entryColumns.
func scanEntry(rows *sql.Rows) (Entry, error) {
	var e Entry
	err := rows.Scan(&e.Seq, &e.Time, &e.Actor, &e.Action, &e.Target,
		&e.ClientIP, &e.Details, &e.PrevHash, &e.Hash)
	return e, err
}
