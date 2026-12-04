package oidc

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/rarugitu/iam/internal/keys"
	"github.com/rarugitu/iam/internal/rbac"
)

// userinfoResponse is exactly the PRD §5.5 userinfo body.
type userinfoResponse struct {
	Subject           string   `json:"sub"`
	PreferredUsername string   `json:"preferred_username"`
	Roles             []string `json:"roles"`
}

// errBadAccessToken covers every reason a bearer token is refused; the
// wrapped detail goes to the log only.
var errBadAccessToken = errors.New("oidc: access token refused")

// UserInfo handles GET and POST /userinfo (PRD §5.4, §5.5, OIDC Core
// §5.3). The bearer access token comes in the Authorization header or, for
// POST, as access_token in a form-encoded body (RFC 6750 §2.1, §2.2),
// never in the query string and never as a cookie. The token must be one
// iam signed as an access token (typ at+jwt, so an ID token is refused),
// with a published key, iss = the issuer, aud = its client_id naming an
// existing app client, and not expired. The user must still be active.
// The body has sub, preferred_username and the user's current roles on
// the token's client. Refusals are RFC 6750 §3 challenges; every response
// is no-store (PRD §6); the CORS headers are set by internal/server.
func (o *OIDC) UserInfo(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token, problem := bearerToken(r)
	switch {
	case problem != "":
		bearerError(w, http.StatusBadRequest, "invalid_request", problem)
		return
	case token == "":
		// RFC 6750 §3.1: no error code when no credentials were sent.
		w.Header().Set("WWW-Authenticate", `Bearer`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	resp, err := o.userinfo(r.Context(), token)
	switch {
	case errors.Is(err, errBadAccessToken):
		o.logger.Info("userinfo: refused", "reason", err.Error())
		bearerError(w, http.StatusUnauthorized, "invalid_token", "the access token is invalid, expired, or its user is no longer active")
		return
	case err != nil:
		o.internalError(w, r, err)
		return
	}
	body, err := json.Marshal(resp)
	if err != nil {
		o.internalError(w, r, fmt.Errorf("userinfo: %w", err))
		return
	}
	writeJSON(w, body)
}

// bearerToken returns the request's bearer token, "" when it sent none,
// or a problem when the request is malformed (RFC 6750 §3.1
// invalid_request): a token sent more than one way or more than once, an
// empty Bearer credential, or a body that isn't valid form encoding.
func bearerToken(r *http.Request) (token, problem string) {
	var found []string
	switch h := r.Header.Values("Authorization"); len(h) {
	case 0:
	case 1:
		scheme, cred, _ := strings.Cut(h[0], " ")
		// Another scheme (Basic, ...) carries no bearer token.
		if strings.EqualFold(scheme, "Bearer") {
			cred = strings.TrimLeft(cred, " ")
			if cred == "" {
				return "", "the Bearer credential is empty"
			}
			found = append(found, cred)
		}
	default:
		return "", "Authorization must be sent at most once"
	}
	// Only a POST body can carry the token. ParseForm also parses the
	// query, so a GET with a stray malformed query must not reach it.
	if r.Method == http.MethodPost {
		// PostForm holds the body only, and only when it is form-encoded.
		if err := r.ParseForm(); err != nil {
			return "", "the request must be form-encoded"
		}
		switch v := r.PostForm["access_token"]; len(v) {
		case 0:
		case 1:
			if v[0] == "" {
				return "", "access_token is empty"
			}
			found = append(found, v[0])
		default:
			return "", "access_token must be sent at most once"
		}
	}
	switch len(found) {
	case 0:
		return "", ""
	case 1:
		return found[0], ""
	default:
		// RFC 6750 §2: clients must not use more than one method.
		return "", "the access token must be sent in the header or the body, not both"
	}
}

// userinfo checks token and reads the claims for its user, in one read
// transaction.
func (o *OIDC) userinfo(ctx context.Context, token string) (userinfoResponse, error) {
	tok, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return userinfoResponse{}, fmt.Errorf("%w: %w", errBadAccessToken, err)
	}
	if len(tok.Headers) != 1 {
		return userinfoResponse{}, fmt.Errorf("%w: %d signatures", errBadAccessToken, len(tok.Headers))
	}
	h := tok.Headers[0]
	// PRD §5.5: typ tells an access token from an ID token.
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); typ != typAccessToken {
		return userinfoResponse{}, fmt.Errorf("%w: typ %q", errBadAccessToken, typ)
	}
	now := o.now()
	var resp userinfoResponse
	err = o.store.Read(ctx, func(tx *sql.Tx) error {
		infos, err := keys.List(ctx, tx, now)
		if err != nil {
			return err
		}
		i := -1
		for j, k := range infos {
			if k.Kid == h.KeyID {
				i = j
			}
		}
		if i < 0 {
			return fmt.Errorf("%w: unknown kid", errBadAccessToken)
		}
		var c accessTokenClaims
		if err := tok.Claims(infos[i].Public, &c); err != nil {
			return fmt.Errorf("%w: %w", errBadAccessToken, err)
		}
		switch {
		case c.Issuer != o.issuer:
			return fmt.Errorf("%w: wrong iss", errBadAccessToken)
		case c.Expiry <= now.Unix():
			return fmt.Errorf("%w: expired", errBadAccessToken)
		case c.Subject == "":
			return fmt.Errorf("%w: no sub", errBadAccessToken)
		case c.Audience == "" || c.Audience != c.ClientID || c.Audience == rbac.IAMClient:
			return fmt.Errorf("%w: wrong aud", errBadAccessToken)
		}
		// A deleted client's tokens are dead: their roles are gone too.
		var n int
		if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM clients WHERE client_id = ?`, c.Audience).Scan(&n); err != nil {
			return fmt.Errorf("oidc: userinfo client: %w", err)
		}
		if n == 0 {
			return fmt.Errorf("%w: unknown client", errBadAccessToken)
		}
		// PRD §5.5: 401 once the user is no longer active.
		var status string
		err = tx.QueryRowContext(ctx, `SELECT username, status FROM users WHERE sub = ?`, c.Subject).
			Scan(&resp.PreferredUsername, &status)
		if errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("%w: unknown user", errBadAccessToken)
		}
		if err != nil {
			return fmt.Errorf("oidc: userinfo user: %w", err)
		}
		if status != rbac.StatusActive {
			return fmt.Errorf("%w: user not active", errBadAccessToken)
		}
		resp.Subject = c.Subject
		resp.Roles, err = clientRoles(ctx, tx, c.Subject, c.Audience)
		return err
	})
	return resp, err
}

// bearerError writes an RFC 6750 §3 challenge with error code and
// description (both from fixed strings, so no quoting is needed).
func bearerError(w http.ResponseWriter, status int, code, description string) {
	w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer error=%q, error_description=%q`, code, description))
	w.WriteHeader(status)
}
