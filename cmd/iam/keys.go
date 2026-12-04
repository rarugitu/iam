package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/keys"
	"github.com/rarugitu/iam/internal/store"
)

// keysRotate runs `iam keys rotate [--emergency]` (PRD §5.5, §8) against
// the live database; a running server picks the change up without a
// restart. Without --emergency it publishes a new key that signs 24 h
// from now, and refuses if a rotation is pending or the master key can't
// open the stored keys. With --emergency it replaces every key with one
// that signs at once, and first, in the same transaction, appends an
// audit.rekeyed anchor if the master key was replaced (PRD §5.8, §8; see
// audit.Tx.Rekey). The kid and times go to stdout; the audit witness and
// what happened to the audit log go to stderr.
func keysRotate(ctx context.Context, cmd command, env env) error {
	cfg, err := loadConfig(env.getenv, envDB, envMasterKeyFile)
	if err != nil {
		return err
	}
	k, err := keys.New(cfg.masterKey)
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewJSONHandler(env.stderr, nil))
	log, err := audit.New(cfg.masterKey, logger, time.Now)
	if err != nil {
		return err
	}
	s, err := store.Open(ctx, cfg.db)
	if err != nil {
		return err
	}
	defer s.Close()
	var info keys.Info
	var removed int64
	var rk audit.Rekeying
	err = log.Write(ctx, s, func(tx *audit.Tx) error {
		var err error
		if cmd.emergency {
			// The stored signing keys not opening is the evidence that
			// the master key was replaced (see audit.Tx.Rekey).
			replaced := k.Check(ctx, tx.Tx)
			if replaced != nil && !errors.Is(replaced, keys.ErrUndecryptable) {
				return replaced
			}
			if rk, err = tx.Rekey(ctx, cliActor, replaced != nil); err != nil {
				return err
			}
			info, removed, err = k.RotateEmergency(ctx, tx, cliActor, time.Now())
		} else {
			info, err = k.Rotate(ctx, tx, cliActor, time.Now())
		}
		return err
	})
	if err != nil {
		return err
	}
	if cmd.emergency {
		fmt.Fprintf(env.stderr, "removed %d signing keys; tokens they signed no longer verify once apps refetch /jwks.json\n", removed)
		switch {
		case rk.Last > 0:
			fmt.Fprintf(env.stderr, "audit log: no entry verifies under this master key; appended %s: "+
				"entries up to %d were written under a replaced master key and can't be verified, verification starts after them; "+
				"its last_hash must equal the hash of entry %d in the log pipeline's witness copy, or the log was changed before this rotation\n",
				audit.ActionRekeyed, rk.Last, rk.Last)
		case rk.NotReplaced:
			fmt.Fprintf(env.stderr, "audit log: no entry verifies under this master key, but the signing keys open with it, so it wasn't replaced: "+
				"the log was changed outside iam; no %s entry appended\n", audit.ActionRekeyed)
		case rk.Changed > 0:
			fmt.Fprintf(env.stderr, "audit log: the newest entry doesn't verify under this master key but entry %d does: "+
				"the log was changed outside iam; no %s entry appended\n", rk.Changed, audit.ActionRekeyed)
		}
	}
	_, err = fmt.Fprintf(env.stdout, "signing key %s published, signs from %s\n",
		info.Kid, info.SignsFrom.Format(time.RFC3339))
	return err
}
