package main

import (
	"context"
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
// that signs at once. The kid and times go to stdout; the audit witness
// goes to stderr.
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
	err = log.Write(ctx, s, func(tx *audit.Tx) error {
		var err error
		if cmd.emergency {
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
	}
	_, err = fmt.Fprintf(env.stdout, "signing key %s published, signs from %s\n",
		info.Kid, info.SignsFrom.Format(time.RFC3339))
	return err
}
