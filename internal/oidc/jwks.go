package oidc

import (
	"database/sql"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/go-jose/go-jose/v4"

	"github.com/rarugitu/iam/internal/keys"
)

// JWKS serves /jwks.json (PRD §5.5): every stored key, next, active and
// retired, as an RS256 signing key whose kid is its RFC 7638 thumbprint.
// The keys are read from the database on every request (no in-memory
// copies, PRD §7), so a CLI rotation shows up at once; the 1 h cache
// header keeps app traffic low.
func (o *OIDC) JWKS(w http.ResponseWriter, r *http.Request) {
	var infos []keys.Info
	err := o.store.Read(r.Context(), func(tx *sql.Tx) error {
		var err error
		infos, err = keys.List(r.Context(), tx, o.now())
		return err
	})
	if err != nil {
		o.internalError(w, r, err)
		return
	}
	set := jose.JSONWebKeySet{Keys: make([]jose.JSONWebKey, 0, len(infos))}
	for _, k := range infos {
		set.Keys = append(set.Keys, jose.JSONWebKey{
			Key:       k.Public,
			KeyID:     k.Kid,
			Algorithm: string(jose.RS256),
			Use:       "sig",
		})
	}
	body, err := json.Marshal(set)
	if err != nil {
		o.internalError(w, r, fmt.Errorf("jwks: %w", err))
		return
	}
	w.Header().Set("Cache-Control", JWKSCacheControl)
	writeJSON(w, body)
}
