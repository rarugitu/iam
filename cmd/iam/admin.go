package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/authn"
	"github.com/rarugitu/iam/internal/keys"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/store"
)

// cliActor is the audit actor for every CLI change (PRD §5.8, §8).
var cliActor = audit.Actor{ID: audit.ActorCLI}

// adminCreate runs `iam admin create <username>`: a new invited user with
// role admin on client iam and an enrollment link, in one transaction
// (PRD §5.2 "First admin"). The link goes to stdout, alone on its line.
func adminCreate(ctx context.Context, cmd command, env env) error {
	if !rbac.ValidUsername(cmd.arg) {
		return rbac.ErrInvalidUsername
	}
	return withAudit(ctx, env, func(write writeFunc, issuer string) error {
		var link authn.IssuedLink
		err := write(func(tx *audit.Tx) error {
			u, err := rbac.CreateUser(ctx, tx, cliActor, cmd.arg)
			if err != nil {
				return err
			}
			if err := rbac.GrantRole(ctx, tx, cliActor, u.Sub, rbac.IAMClient, rbac.AdminRole); err != nil {
				return err
			}
			link, err = authn.IssueLink(ctx, tx, cliActor, time.Now(), u.Sub)
			return err
		})
		if err != nil {
			return err
		}
		return printLink(env, issuer, cmd.arg, link)
	})
}

// adminReenroll runs `iam admin reenroll <username>`, the out-of-band
// recovery path (PRD §5.2). An active user gets a 1 h re-enroll link that
// replaces their passkeys when used; a user who never enrolled gets a fresh
// 24 h enrollment link. Either revokes the user's earlier unused link.
func adminReenroll(ctx context.Context, cmd command, env env) error {
	if !rbac.ValidUsername(cmd.arg) {
		return rbac.ErrInvalidUsername
	}
	return withAudit(ctx, env, func(write writeFunc, issuer string) error {
		var link authn.IssuedLink
		err := write(func(tx *audit.Tx) error {
			u, err := rbac.UserByUsername(ctx, tx, cmd.arg)
			if errors.Is(err, rbac.ErrNotFound) {
				return fmt.Errorf("no user named %q", cmd.arg)
			}
			if err != nil {
				return err
			}
			link, err = authn.IssueLink(ctx, tx, cliActor, time.Now(), u.Sub)
			if errors.Is(err, authn.ErrLinkDisabledUser) {
				return fmt.Errorf("user %q is disabled; re-enable it first", cmd.arg)
			}
			return err
		})
		if err != nil {
			return err
		}
		return printLink(env, issuer, cmd.arg, link)
	})
}

// writeFunc runs fn in one audited write transaction (audit.Log.Write)
// after checking, in that transaction, that the master key opens the
// stored signing keys.
type writeFunc func(fn func(tx *audit.Tx) error) error

// withAudit loads the config the admin commands need, opens the live
// database (a running server may be writing to it: writes wait for the
// lock, PRD §7) and the audit log, whose slog witness goes to stderr.
func withAudit(ctx context.Context, env env, fn func(write writeFunc, issuer string) error) error {
	cfg, err := loadConfig(env.getenv, envIssuer, envDB, envMasterKeyFile)
	if err != nil {
		return err
	}
	logger := slog.New(slog.NewJSONHandler(env.stderr, nil))
	log, err := audit.New(cfg.masterKey, logger, time.Now)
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
	return fn(func(fn func(tx *audit.Tx) error) error {
		return checkedWrite(ctx, log, k, s, fn)
	}, cfg.issuer)
}

// checkedWrite is log.Write for the CLI writers other than `keys rotate`:
// it first opens every stored signing key in the same transaction and
// fails with keys.ErrUndecryptable, which names `iam keys rotate
// --emergency`, when the master key can't (PRD §5.5). The transaction
// then rolls back, so no audit entry is written under a master key that
// replaced the one the log was written under before --emergency appends
// its audit.rekeyed anchor (PRD §5.8). An empty keys table passes: there
// is nothing sealed yet.
func checkedWrite(ctx context.Context, log *audit.Log, k *keys.Keys, s *store.Store, fn func(tx *audit.Tx) error) error {
	return log.Write(ctx, s, func(tx *audit.Tx) error {
		if err := k.Check(ctx, tx.Tx); err != nil {
			return err
		}
		return fn(tx)
	})
}

// printLink writes the link to stdout and what it is to stderr, so
// `link=$(iam admin create bob)` captures only the link. The token travels
// in the fragment, never in a path or query (PRD §5.2).
func printLink(env env, issuer, username string, l authn.IssuedLink) error {
	what := "enrollment"
	if l.Kind == authn.LinkReenroll {
		what = "re-enroll"
	}
	fmt.Fprintf(env.stderr, "%s link for %s, single use, valid until %s:\n",
		what, username, l.ExpiresAt.UTC().Format(time.RFC3339))
	_, err := fmt.Fprintf(env.stdout, "%s/enroll#%s\n", issuer, l.Token)
	return err
}
