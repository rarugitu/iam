package api

import (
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
}

// New returns the UI's JSON API over s. issuer is the validated
// https://<host> that enrollment links start with, log records audit
// entries, ceremonies runs the WebAuthn ceremonies, logger receives what
// isn't audited (rejected passkeys, internal errors).
func New(issuer string, s *store.Store, log *audit.Log, ceremonies *authn.Ceremonies, logger *slog.Logger, now func() time.Time) *API {
	return &API{issuer: issuer, store: s, log: log, ceremonies: ceremonies, logger: logger, now: now}
}

// internalError logs err and answers 500 without details (the HTTP layer
// never leaks internals).
func (a *API) internalError(w http.ResponseWriter, r *http.Request, err error) {
	a.logger.Error("api", "method", r.Method, "path", r.URL.Path, "err", err)
	writeError(w, http.StatusInternalServerError, "Something went wrong. Please try again.")
}
