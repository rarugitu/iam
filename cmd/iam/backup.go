package main

import (
	"context"
	"fmt"
	"log/slog"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/store"
)

// backupCmd runs `iam backup <file>` (PRD §8): a consistent copy of the
// live database while the server runs, replacing file if it exists. The
// command is audited like every CLI action (PRD §5.8): backup.started is
// written first, so a copy is never made without a record and every copy
// holds the record of its own making; backup.written follows once the
// copy is in place, so the live log tells finished backups from failed
// ones. A failed copy leaves the previous file in place. The audit witness
// goes to stderr.
func backupCmd(ctx context.Context, cmd command, env env) error {
	cfg, err := loadConfig(env.getenv, envDB, envMasterKeyFile)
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
	err = log.Write(ctx, s, func(tx *audit.Tx) error {
		return tx.Record(ctx, cliActor, "backup.started", "", "file="+cmd.arg)
	})
	if err != nil {
		return err
	}
	if err := s.Backup(ctx, cmd.arg); err != nil {
		return err
	}
	err = log.Write(ctx, s, func(tx *audit.Tx) error {
		return tx.Record(ctx, cliActor, "backup.written", "", "file="+cmd.arg)
	})
	if err != nil {
		return fmt.Errorf("backup written to %s, but not recorded: %w", cmd.arg, err)
	}
	_, err = fmt.Fprintf(env.stdout, "backup written to %s\n", cmd.arg)
	return err
}
