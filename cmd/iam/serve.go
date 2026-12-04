package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/keys"
	"github.com/rarugitu/iam/internal/server"
	"github.com/rarugitu/iam/internal/store"
)

// serveCmd runs `iam serve`: the HTTPS server until SIGTERM (PRD §8). All
// six variables are checked at startup, including those that later tasks
// use (issuer for WebAuthn and tokens, master key for keys and audit), so a
// bad deployment fails at once rather than on the first login.
func serveCmd(ctx context.Context, _ command, env env) error {
	cfg, err := loadConfig(env.getenv, envIssuer, envDB, envListen, envMasterKeyFile, envTLSCert, envTLSKey)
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
	logger.Info("starting", "issuer", cfg.issuer)
	return server.Run(ctx, server.Config{
		Listen:  cfg.listen,
		TLSCert: cfg.tlsCert,
		TLSKey:  cfg.tlsKey,
		Issuer:  cfg.issuer,
		Store:   s,
		Audit:   log,
		Keys:    k,
		Logger:  logger,
	})
}
