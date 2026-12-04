package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/keys"
	"github.com/rarugitu/iam/internal/store"
)

// backupsKept is how many dated copies `iam backup <dir>` keeps, the new
// one included (PRD §8: daily backups kept 14 days).
const backupsKept = 14

// datedBackup matches the names `iam backup <dir>` writes; group 1 is the
// UTC date. Pruning touches no other name.
var datedBackup = regexp.MustCompile(`^iam-([0-9]{4}-[0-9]{2}-[0-9]{2})\.db$`)

// backupCmd runs `iam backup <file|dir>` (PRD §8): a consistent copy of the
// live database while the server runs. A file argument is replaced if it
// exists. An existing directory gets `iam-<UTC date>.db` (a second run on
// the same day replaces that day's copy), and once the copy is in place
// the oldest dated copies beyond backupsKept are deleted; a failed copy
// deletes nothing. Copies dated after today are left alone and reported.
//
// The command is audited like every CLI action (PRD §5.8): backup.started
// is written first, so a copy is never made without a record and every
// copy holds the record of its own making; backup.written follows once the
// copy is in place (and old copies are pruned, which it lists), so the
// live log tells finished backups from failed ones. A failed copy leaves
// the previous file in place. The audit witness goes to stderr.
func backupCmd(ctx context.Context, cmd command, env env) error {
	cfg, err := loadConfig(env.getenv, envDB, envMasterKeyFile)
	if err != nil {
		return err
	}
	target, dir := cmd.arg, ""
	if fi, err := os.Stat(cmd.arg); err == nil && fi.IsDir() {
		dir = cmd.arg
		target = filepath.Join(dir, "iam-"+env.now().UTC().Format(time.DateOnly)+".db")
	} else if strings.HasSuffix(cmd.arg, string(os.PathSeparator)) {
		return fmt.Errorf("%s is not a directory", cmd.arg)
	}
	logger := slog.New(slog.NewJSONHandler(env.stderr, nil))
	log, err := audit.New(cfg.masterKey, logger, env.now)
	if err != nil {
		return err
	}
	k, err := keys.New(cfg.masterKey)
	if err != nil {
		return err
	}
	s, err := store.Open(ctx, cfg.db)
	if err != nil {
		return err
	}
	defer s.Close()
	// Refuses before copying when the master key can't open the signing
	// keys (PRD §5.5), so the daily backup fails loudly during a lost-key
	// incident instead of writing entries under the new key.
	err = checkedWrite(ctx, log, k, s, func(tx *audit.Tx) error {
		return tx.Record(ctx, cliActor, "backup.started", "", "file="+target)
	})
	if err != nil {
		return err
	}
	if err := s.Backup(ctx, target); err != nil {
		return err
	}
	details := "file=" + target
	var removed, future []string
	var pruneErr error
	if dir != "" {
		removed, future, pruneErr = pruneBackups(dir, filepath.Base(target), cfg.db)
		if len(removed) > 0 {
			details += " removed=" + strings.Join(removed, ",")
		}
		if len(future) > 0 {
			details += " future=" + strings.Join(future, ",")
		}
	}
	err = log.Write(ctx, s, func(tx *audit.Tx) error {
		return tx.Record(ctx, cliActor, "backup.written", "", details)
	})
	if err != nil {
		return fmt.Errorf("backup written to %s, but not recorded: %w", target, err)
	}
	if _, err := fmt.Fprintf(env.stdout, "backup written to %s\n", target); err != nil {
		return err
	}
	for _, name := range removed {
		if _, err := fmt.Fprintf(env.stdout, "removed old backup %s\n", filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	for _, name := range future {
		if _, err := fmt.Fprintf(env.stdout, "kept future-dated backup %s (not counted or deleted; check the node clock)\n", filepath.Join(dir, name)); err != nil {
			return err
		}
	}
	if pruneErr != nil {
		return fmt.Errorf("backup written to %s, but old copies not pruned: %w", target, pruneErr)
	}
	return nil
}

// pruneBackups deletes the oldest dated copies in dir so that backupsKept
// remain, counting current (the copy just written, always kept). It
// considers only regular files whose whole name is `iam-<valid date>.db`,
// never the live database (live, as named by IAM_DB), and returns the
// names it removed, oldest first.
//
// Copies dated after current (left by a node clock that ran ahead) are
// neither counted nor deleted: counting them would crowd out the real
// copies, and deleting them would drop backups whose real age is unknown.
// They are returned as future so the run can report them.
func pruneBackups(dir, current, live string) (removed, future []string, err error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, nil, err
	}
	today := datedBackup.FindStringSubmatch(current)[1]
	var older []string // ReadDir sorts by name, and so by date
	for _, e := range entries {
		m := datedBackup.FindStringSubmatch(e.Name())
		if m == nil || e.Name() == current || !e.Type().IsRegular() {
			continue
		}
		if _, err := time.Parse(time.DateOnly, m[1]); err != nil {
			continue
		}
		if sameFile(filepath.Join(dir, e.Name()), live) {
			continue
		}
		if m[1] > today { // both YYYY-MM-DD, so string order is date order
			future = append(future, e.Name())
			continue
		}
		older = append(older, e.Name())
	}
	excess := len(older) - (backupsKept - 1)
	if excess <= 0 {
		return nil, future, nil
	}
	var errs []error
	for _, name := range older[:excess] {
		if err := os.Remove(filepath.Join(dir, name)); err != nil {
			errs = append(errs, err)
			continue
		}
		removed = append(removed, name)
	}
	return removed, future, errors.Join(errs...)
}

// sameFile reports whether a and b name the same existing file.
func sameFile(a, b string) bool {
	fa, err := os.Stat(a)
	if err != nil {
		return false
	}
	fb, err := os.Stat(b)
	return err == nil && os.SameFile(fa, fb)
}
