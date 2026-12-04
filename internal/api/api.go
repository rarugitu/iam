package api

import (
	"context"
	"log/slog"
	"net/http"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/authn"
	"github.com/rarugitu/iam/internal/store"
)

// API holds what the /api handlers share. internal/server registers its
// handler methods; the API itself registers nothing.
type API struct {
	issuer     string // https://<host>, for the links shown to admins
	store      *store.Store
	log        *audit.Log
	ceremonies *authn.Ceremonies
	logger     *slog.Logger
	now        func() time.Time
	resume     Resume
}

// Resume finishes the pending authorization request id for sub, signed in
// by a passkey ceremony at authTime, and returns where the browser goes
// next (oidc.OIDC.Resume).
type Resume func(ctx context.Context, id, sub string, authTime time.Time) (string, error)

// New returns the UI's JSON API over s. issuer is the validated
// https://<host> that enrollment links start with, log records audit
// entries, ceremonies runs the WebAuthn ceremonies, logger receives what
// isn't audited (rejected passkeys, internal errors), and resume finishes
// the authorization request a login was for.
func New(issuer string, s *store.Store, log *audit.Log, ceremonies *authn.Ceremonies, logger *slog.Logger, now func() time.Time, resume Resume) *API {
	return &API{issuer: issuer, store: s, log: log, ceremonies: ceremonies, logger: logger, now: now, resume: resume}
}

// internalError logs err and answers 500 without details (the HTTP layer
// never leaks internals).
func (a *API) internalError(w http.ResponseWriter, r *http.Request, err error) {
	a.logger.Error("api", "method", r.Method, "path", r.URL.Path, "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong. Please try again.")
}
