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
			// The database alone can't tell a replaced key from a log
			// whose every hash and signing key were changed (M5.99), so the
			// operator compares the master-key fingerprint with entry N's
			// witness line (PRD §5.8 Re-keying). A matching last_hash only
			// shows that nothing was removed from the end: a database writer
			// without the master key can change entries' contents and keep
			// their stored hashes (M5.R2).
			fmt.Fprintf(env.stderr, "audit log: no entry verifies under this master key; appended %s: "+
				"entries up to %[2]d were written under a replaced master key and can't be verified, verification starts after them\n"+
				"audit log: this master key's fingerprint is %[3]s; find entry %[2]d's witness line in the log pipeline: "+
				"if its master_key_fingerprint is also %[3]s, the master key was not replaced and the database was changed outside iam: "+
				"restore a backup instead (see \"Lost master key\" in docs/runbooks.md)\n"+
				"audit log: entry %[2]d's witness hash must equal the anchor's last_hash and no entry may come after %[2]d, "+
				"or entries were removed before this rotation; even then entries up to %[2]d can't be verified "+
				"(a database writer without the master key can change their contents and keep their hashes): "+
				"trust one of them only after comparing it with its witness line\n",
				audit.ActionRekeyed, rk.Last, log.Fingerprint())
		case rk.NotReplaced:
			fmt.Fprintf(env.stderr, "audit log: no entry verifies under this master key, but the signing keys open with it, so it wasn't replaced: "+
				"the log was changed outside iam; no %s entry appended\n", audit.ActionRekeyed)
		case rk.Changed > 0:
			fmt.Fprintf(env.stderr, "audit log: the newest entry doesn't verify under this master key but entry %d does: "+
				"the log was changed outside iam; no %s entry appended\n", rk.Changed, audit.ActionRekeyed)
		}
		if rk.Last == 0 {
			// No anchor: say so whenever the chain still doesn't verify,
			// including when the newest entries do (entries written under
			// this master key before the rotation), where Rekey reports
			// nothing (M5.R1).
			if err := explainBroken(ctx, env, log, s, rk); err != nil {
				return fmt.Errorf("signing key %s published, but the audit log wasn't checked: %w", info.Kid, err)
			}
		}
	}
	_, err = fmt.Fprintf(env.stdout, "signing key %s published, signs from %s\n",
		info.Kid, info.SignsFrom.Format(time.RFC3339))
	return err
}

// explainBroken runs a full verification of the audit log after an
// emergency rotation that appended no audit.rekeyed anchor, and when it
// fails names the first failing entry on stderr. Rekey stays silent when
// the newest entry verifies, so that case gets its own explanation. The
// CLI writers refuse while the signing keys don't open (PRD §5.5, M5.R6),
// so through iam it happens only when the key was replaced while no
// signing key was stored yet, which leaves the commands nothing to check
// (PRD §5.8, §8).
func explainBroken(ctx context.Context, env env, log *audit.Log, s *store.Store, rk audit.Rekeying) error {
	st, err := log.Check(ctx, s)
	if err != nil || st.Broken == nil {
		return err
	}
	if rk == (audit.Rekeying{}) {
		fmt.Fprintf(env.stderr, "audit log: the newest entry verifies under this master key, so no %s entry appended, "+
			"but an older one doesn't: either the master key was replaced before iam stored a signing key, "+
			"so the commands run since then wrote entries under it, or the log was changed outside iam\n", audit.ActionRekeyed)
	}
	fmt.Fprintf(env.stderr, "audit log: verification fails at entry %d (%s); the Audit log page keeps reporting it "+
		"and pruning stays skipped: see \"Lost master key\" in docs/runbooks.md\n", st.Broken.Seq, st.Broken.Reason)
	return nil
}
