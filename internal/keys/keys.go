// Package keys manages iam's token signing keys (PRD §5.5): RSA-2048 for
// RS256, encrypted at rest with AES-256-GCM under a key derived from the
// master key (PRD §6), and rotated through the states next, active,
// retired and deleted.
//
// The state of a key follows from its signs_from time and the clock (see
// migration 0003), so the switch to a new key needs no writer at that
// moment, and a rotation written by `iam keys rotate` is seen by a running
// server on its next read: nothing is cached (PRD §7).
package keys

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"
	"time"

	"github.com/rarugitu/iam/internal/audit"
)

// Lifetimes (PRD §5.5).
const (
	// RotationPeriod is how long a key signs before automatic rotation.
	RotationPeriod = 90 * 24 * time.Hour
	// PublishLead is how long a key is published before it signs.
	PublishLead = 24 * time.Hour
	// RetireGrace is how long a key stays published after it stops signing.
	RetireGrace = 24 * time.Hour
	// MaintainInterval is how often `iam serve` runs Maintain. Rotations
	// and deletions happen up to this late, which only lengthens the
	// publish windows.
	MaintainInterval = time.Hour
)

const (
	rsaBits = 2048
	// hkdfInfo binds the derived key to this one use of the master key
	// (which also derives the audit HMAC key, PRD §6).
	hkdfInfo = "iam signing-key AES-256-GCM v1"
	// aadPrefix starts the GCM additional data, followed by the kid, so a
	// sealed key can't be moved to another row.
	aadPrefix = "iam-signing-key-v1:"
)

// State is a key's place in the rotation (PRD §5.5). Deleted keys have no
// row, so they have no State.
type State string

const (
	StateNext    State = "next"
	StateActive  State = "active"
	StateRetired State = "retired"
)

var (
	// ErrUndecryptable means the master key can't open a stored key: it was
	// lost or replaced. `iam keys rotate --emergency` is the fix (PRD §5.5).
	ErrUndecryptable = errors.New("signing keys can't be decrypted with this master key; if the master key was lost or replaced, run `iam keys rotate --emergency`; " +
		"if it wasn't, the database was changed outside iam: restore a backup instead, since --emergency would mark the audit log as re-keyed")
	// ErrNoActiveKey means no stored key signs now.
	ErrNoActiveKey = errors.New("keys: no active signing key")
	// ErrRotationPending means a next key exists already.
	ErrRotationPending = errors.New("keys: a rotation is already pending")
)

// Info is a stored key without its private part. Every stored key is
// published in JWKS (PRD §5.5).
type Info struct {
	Kid       string
	State     State
	CreatedAt time.Time // published from
	SignsFrom time.Time
	Public    *rsa.PublicKey
}

// Signing is the active key, decrypted.
type Signing struct {
	Kid string
	Key *rsa.PrivateKey
}

// Keys seals and opens private keys with the master key. It holds no
// database state.
type Keys struct {
	aead cipher.AEAD
}

// New derives the key-encryption key from the 32-byte master key.
func New(masterKey []byte) (*Keys, error) {
	if len(masterKey) != 32 {
		return nil, fmt.Errorf("keys: master key is %d bytes, want 32", len(masterKey))
	}
	kek, err := hkdf.Key(sha256.New, masterKey, nil, hkdfInfo, 32)
	if err != nil {
		return nil, fmt.Errorf("keys: derive key: %w", err)
	}
	block, err := aes.NewCipher(kek)
	if err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("keys: %w", err)
	}
	return &Keys{aead: aead}, nil
}

// row is a stored key.
type row struct {
	kid       string
	public    []byte
	sealed    []byte
	createdAt int64
	signsFrom int64
}

// rows returns every stored key, oldest signs_from first.
func rows(ctx context.Context, tx *sql.Tx) ([]row, error) {
	rs, err := tx.QueryContext(ctx,
		`SELECT kid, public_key, private_key, created_at, signs_from FROM signing_keys ORDER BY signs_from`)
	if err != nil {
		return nil, fmt.Errorf("keys: list: %w", err)
	}
	defer rs.Close()
	var out []row
	for rs.Next() {
		var r row
		if err := rs.Scan(&r.kid, &r.public, &r.sealed, &r.createdAt, &r.signsFrom); err != nil {
			return nil, fmt.Errorf("keys: list: %w", err)
		}
		out = append(out, r)
	}
	if err := rs.Err(); err != nil {
		return nil, fmt.Errorf("keys: list: %w", err)
	}
	return out, nil
}

// activeIndex returns the index of the key that signs at now in rs (sorted
// by signs_from), or -1.
func activeIndex(rs []row, now time.Time) int {
	i := -1
	for j, r := range rs {
		if r.signsFrom <= now.Unix() {
			i = j
		}
	}
	return i
}

// List returns every stored key with its state at now, oldest signs_from
// first. All of them are published (PRD §5.5).
func List(ctx context.Context, tx *sql.Tx, now time.Time) ([]Info, error) {
	rs, err := rows(ctx, tx)
	if err != nil {
		return nil, err
	}
	active := activeIndex(rs, now)
	out := make([]Info, 0, len(rs))
	for i, r := range rs {
		pub, err := parsePublic(r.public)
		if err != nil {
			return nil, fmt.Errorf("keys: key %s: %w", r.kid, err)
		}
		st := StateRetired
		switch {
		case i == active:
			st = StateActive
		case i > active:
			st = StateNext
		}
		out = append(out, Info{
			Kid:       r.kid,
			State:     st,
			CreatedAt: time.Unix(r.createdAt, 0).UTC(),
			SignsFrom: time.Unix(r.signsFrom, 0).UTC(),
			Public:    pub,
		})
	}
	return out, nil
}

// Active returns the key that signs at now, decrypted. A running server
// calls it for every token, so a CLI rotation takes effect without a
// restart.
func (k *Keys) Active(ctx context.Context, tx *sql.Tx, now time.Time) (Signing, error) {
	var r row
	err := tx.QueryRowContext(ctx,
		`SELECT kid, public_key, private_key, created_at, signs_from FROM signing_keys
		 WHERE signs_from <= ? ORDER BY signs_from DESC LIMIT 1`, now.Unix()).
		Scan(&r.kid, &r.public, &r.sealed, &r.createdAt, &r.signsFrom)
	if errors.Is(err, sql.ErrNoRows) {
		return Signing{}, ErrNoActiveKey
	}
	if err != nil {
		return Signing{}, fmt.Errorf("keys: active: %w", err)
	}
	priv, err := k.open(r)
	if err != nil {
		return Signing{}, err
	}
	return Signing{Kid: r.kid, Key: priv}, nil
}

// Check opens every stored key. It fails with ErrUndecryptable when the
// master key can't (PRD §5.5: `iam serve` then refuses to start).
func (k *Keys) Check(ctx context.Context, tx *sql.Tx) error {
	rs, err := rows(ctx, tx)
	if err != nil {
		return err
	}
	for _, r := range rs {
		if _, err := k.open(r); err != nil {
			return err
		}
	}
	return nil
}

// Maintain is the automatic part of rotation, run by `iam serve` at start
// and every MaintainInterval, as actor system (PRD §5.5):
//   - no key at all (first run): create one that signs at once;
//   - delete retired keys whose successor started signing RetireGrace ago;
//   - RotationPeriod−PublishLead after the active key started signing,
//     create the next key, signing RotationPeriod after the active one (or
//     PublishLead from now, if that is later).
//
// It refuses to touch keys the master key can't open, so it never mixes
// keys sealed under two master keys.
func (k *Keys) Maintain(ctx context.Context, tx *audit.Tx, now time.Time) error {
	by := audit.Actor{ID: audit.ActorSystem}
	if err := k.Check(ctx, tx.Tx); err != nil {
		return err
	}
	rs, err := rows(ctx, tx.Tx)
	if err != nil {
		return err
	}
	if len(rs) == 0 {
		_, err := k.create(ctx, tx, by, now, now, "first_run")
		return err
	}
	active := activeIndex(rs, now)
	// rs[i] stopped signing when rs[i+1] started.
	for i := 0; i < active; i++ {
		if now.Unix() < rs[i+1].signsFrom+int64(RetireGrace/time.Second) {
			continue
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM signing_keys WHERE kid = ?`, rs[i].kid); err != nil {
			return fmt.Errorf("keys: delete: %w", err)
		}
		if err := tx.Record(ctx, by, "key.deleted", rs[i].kid, ""); err != nil {
			return err
		}
	}
	if active < 0 || active < len(rs)-1 {
		// No active key (only next ones: the clock went back), or a
		// rotation is already pending.
		return nil
	}
	activeFrom := time.Unix(rs[active].signsFrom, 0)
	if now.Before(activeFrom.Add(RotationPeriod - PublishLead)) {
		return nil
	}
	signsFrom := activeFrom.Add(RotationPeriod)
	if earliest := now.Add(PublishLead); signsFrom.Before(earliest) {
		signsFrom = earliest
	}
	_, err = k.create(ctx, tx, by, now, signsFrom, "scheduled")
	return err
}

// Rotate starts a rotation now (`iam keys rotate`, PRD §5.5): a new next
// key that signs PublishLead from now. It fails with ErrRotationPending if
// a next key exists, and with ErrUndecryptable if the master key can't open
// the stored keys. With no key at all, the new key signs at once, as on a
// server's first run.
func (k *Keys) Rotate(ctx context.Context, tx *audit.Tx, by audit.Actor, now time.Time) (Info, error) {
	if err := k.Check(ctx, tx.Tx); err != nil {
		return Info{}, err
	}
	rs, err := rows(ctx, tx.Tx)
	if err != nil {
		return Info{}, err
	}
	if len(rs) == 0 {
		return k.create(ctx, tx, by, now, now, "first")
	}
	if last := rs[len(rs)-1]; last.signsFrom > now.Unix() {
		return Info{}, fmt.Errorf("%w: key %s signs from %s", ErrRotationPending,
			last.kid, time.Unix(last.signsFrom, 0).UTC().Format(time.RFC3339))
	}
	return k.create(ctx, tx, by, now, now.Add(PublishLead), "manual")
}

// RotateEmergency replaces every stored key with a new one that signs at
// once (`iam keys rotate --emergency`, PRD §5.5): for a compromised key or
// a lost master key. Tokens signed by the old keys stop verifying once apps
// refetch JWKS. Each dropped kid gets its own key.deleted entry, so the
// audit log names the keys an incident removed. It returns the new key and
// how many keys it removed.
func (k *Keys) RotateEmergency(ctx context.Context, tx *audit.Tx, by audit.Actor, now time.Time) (Info, int64, error) {
	rs, err := rows(ctx, tx.Tx)
	if err != nil {
		return Info{}, 0, err
	}
	for _, r := range rs {
		if _, err := tx.ExecContext(ctx, `DELETE FROM signing_keys WHERE kid = ?`, r.kid); err != nil {
			return Info{}, 0, fmt.Errorf("keys: delete: %w", err)
		}
		if err := tx.Record(ctx, by, "key.deleted", r.kid, "reason=emergency"); err != nil {
			return Info{}, 0, err
		}
	}
	removed := int64(len(rs))
	info, err := k.create(ctx, tx, by, now, now, fmt.Sprintf("emergency removed=%d", removed))
	return info, removed, err
}

// create generates, seals and stores a key published from now that signs
// from signsFrom, and audits it as key.created.
func (k *Keys) create(ctx context.Context, tx *audit.Tx, by audit.Actor, now, signsFrom time.Time, reason string) (Info, error) {
	priv, err := rsa.GenerateKey(rand.Reader, rsaBits)
	if err != nil {
		return Info{}, fmt.Errorf("keys: generate: %w", err)
	}
	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return Info{}, fmt.Errorf("keys: %w", err)
	}
	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return Info{}, fmt.Errorf("keys: %w", err)
	}
	kid := Thumbprint(&priv.PublicKey)
	nonce := make([]byte, k.aead.NonceSize())
	rand.Read(nonce)
	sealed := k.aead.Seal(nonce, nonce, privDER, []byte(aadPrefix+kid))
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO signing_keys (kid, public_key, private_key, created_at, signs_from) VALUES (?, ?, ?, ?, ?)`,
		kid, pubDER, sealed, now.Unix(), signsFrom.Unix()); err != nil {
		return Info{}, fmt.Errorf("keys: store: %w", err)
	}
	details := "signs_from=" + signsFrom.UTC().Format(time.RFC3339) + " reason=" + reason
	if err := tx.Record(ctx, by, "key.created", kid, details); err != nil {
		return Info{}, err
	}
	st := StateNext
	if !signsFrom.After(now) {
		st = StateActive
	}
	return Info{
		Kid:       kid,
		State:     st,
		CreatedAt: time.Unix(now.Unix(), 0).UTC(),
		SignsFrom: time.Unix(signsFrom.Unix(), 0).UTC(),
		Public:    &priv.PublicKey,
	}, nil
}

// open decrypts a stored private key and checks it matches the stored
// public key and kid. Every failure is ErrUndecryptable: the row is not
// usable with this master key.
func (k *Keys) open(r row) (*rsa.PrivateKey, error) {
	fail := func() (*rsa.PrivateKey, error) {
		return nil, fmt.Errorf("%w (key %s)", ErrUndecryptable, r.kid)
	}
	ns := k.aead.NonceSize()
	if len(r.sealed) < ns+k.aead.Overhead() {
		return fail()
	}
	der, err := k.aead.Open(nil, r.sealed[:ns], r.sealed[ns:], []byte(aadPrefix+r.kid))
	if err != nil {
		return fail()
	}
	key, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return fail()
	}
	priv, ok := key.(*rsa.PrivateKey)
	if !ok {
		return fail()
	}
	pub, err := parsePublic(r.public)
	if err != nil || !priv.PublicKey.Equal(pub) || Thumbprint(pub) != r.kid {
		return fail()
	}
	return priv, nil
}

func parsePublic(der []byte) (*rsa.PublicKey, error) {
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, fmt.Errorf("parse public key: %w", err)
	}
	pub, ok := key.(*rsa.PublicKey)
	if !ok {
		return nil, errors.New("public key is not RSA")
	}
	return pub, nil
}

// Thumbprint is the RFC 7638 JWK thumbprint of an RSA public key: the
// base64url (no padding) SHA-256 of {"e":…,"kty":"RSA","n":…} with the
// members in that order and no whitespace. It is the key's kid.
func Thumbprint(pub *rsa.PublicKey) string {
	b64 := base64.RawURLEncoding
	e := b64.EncodeToString(big.NewInt(int64(pub.E)).Bytes())
	n := b64.EncodeToString(pub.N.Bytes())
	sum := sha256.Sum256([]byte(`{"e":"` + e + `","kty":"RSA","n":"` + n + `"}`))
	return b64.EncodeToString(sum[:])
}
