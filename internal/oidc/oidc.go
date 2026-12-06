// Package oidc holds iam's OAuth2/OIDC endpoints (PRD §5.4, §5.5):
// discovery, JWKS, /authorize, /token, /userinfo and /logout.
// internal/server registers the handler methods.
package oidc

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/keys"
	"github.com/rarugitu/iam/internal/store"
)

// JWKSCacheControl lets apps cache the key set for an hour (PRD §5.5). Keys
// are published ≥ 24 h before they sign, so a cached set always has the
// key a fresh token names, except after `iam keys rotate --emergency`.
const JWKSCacheControl = "public, max-age=3600"

// OIDC holds what the OIDC handlers share.
type OIDC struct {
	issuer    string
	store     *store.Store
	keys      *keys.Keys
	log       *audit.Log // session.ended on logout
	logger    *slog.Logger
	now       func() time.Time
	discovery []byte // the metadata document; it depends only on issuer
	pending   *pendingStore
}

// New returns the OIDC endpoints for issuer (validated https://<host>) over
// s, signing tokens with the active key that k opens. log records audit
// entries and logger receives internal errors.
func New(issuer string, s *store.Store, k *keys.Keys, log *audit.Log, logger *slog.Logger, now func() time.Time) (*OIDC, error) {
	doc, err := json.Marshal(metadata(issuer))
	if err != nil {
		return nil, fmt.Errorf("oidc: %w", err)
	}
	return &OIDC{issuer: issuer, store: s, keys: k, log: log, logger: logger, now: now, discovery: doc, pending: newPendingStore(now, logger)}, nil
}

// internalError logs err and answers 500 without details.
func (o *OIDC) internalError(w http.ResponseWriter, r *http.Request, err error) {
	o.logger.Error("oidc", "method", r.Method, "path", r.URL.Path, "err", err)
	http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
}

// writeJSON writes body, already encoded, as a 200 JSON response.
func writeJSON(w http.ResponseWriter, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.Write(body)
}
