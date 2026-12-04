package oidc

import (
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"
	"uuid"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/rarugitu/iam/internal/rbac"
)

// TokenTTL is the lifetime of access and ID tokens (PRD §5.5): a constant,
// not a setting.
const TokenTTL = 10 * time.Minute

// typAccessToken is the RFC 9068 header type that sets an access token
// apart from an ID token (PRD §5.5).
const typAccessToken = "at+jwt"

// tokenResponse is the RFC 6749 §5.1 / OIDC Core §3.1.3.3 success body.
type tokenResponse struct {
	AccessToken string `json:"access_token"`
	TokenType   string `json:"token_type"`
	ExpiresIn   int    `json:"expires_in"`
	IDToken     string `json:"id_token"`
	Scope       string `json:"scope"`
}

// idTokenClaims are exactly the PRD §5.5 ID token claims.
type idTokenClaims struct {
	Issuer            string   `json:"iss"`
	Subject           string   `json:"sub"`
	Audience          string   `json:"aud"`
	Expiry            int64    `json:"exp"`
	IssuedAt          int64    `json:"iat"`
	AuthTime          int64    `json:"auth_time"`
	Nonce             string   `json:"nonce,omitempty"`
	PreferredUsername string   `json:"preferred_username"`
	Roles             []string `json:"roles"`
}

// accessTokenClaims are exactly the PRD §5.5 (RFC 9068) access token
// claims.
type accessTokenClaims struct {
	Issuer            string   `json:"iss"`
	Subject           string   `json:"sub"`
	Audience          string   `json:"aud"`
	ClientID          string   `json:"client_id"`
	Expiry            int64    `json:"exp"`
	IssuedAt          int64    `json:"iat"`
	JTI               string   `json:"jti"`
	Scope             string   `json:"scope"`
	PreferredUsername string   `json:"preferred_username"`
	Roles             []string `json:"roles"`
}

// grant is what a consumed code yields: the code row, the user it was
// issued to, that user's roles on the code's client, and the key to sign
// with.
type grant struct {
	clientID, redirectURI, sub, scope, nonce, challenge string
	authTime, expiresAt                                 int64
	username, status                                    string
	roles                                               []string
	kid                                                 string
	key                                                 *rsa.PrivateKey
}

var errNoCode = errors.New("oidc: code unknown or used")

// Token handles POST /token for the authorization code grant with PKCE,
// public clients only (PRD §5.4, §5.5, RFC 6749 §4.1.3, RFC 7636 §4.6).
// The form body must carry grant_type=authorization_code, code,
// redirect_uri, client_id and code_verifier, each once. The code is
// deleted the moment it is presented (single use, PRD §5.5), and only then
// checked: not expired (60 s), issued to this client_id, for exactly this
// redirect_uri, with a verifier whose S256 is the stored challenge, to a
// user who is still active. Any mismatch is invalid_grant, and the code is
// gone either way, so a stolen code can't be retried. On success it
// returns an RS256 ID token and an RFC 9068 access token, both 10 min,
// carrying only this client's roles. Every response is no-store (PRD §6);
// the CORS header is set by internal/server.
func (o *OIDC) Token(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Pragma", "no-cache")
	if err := r.ParseForm(); err != nil {
		tokenError(w, "invalid_request", "the body must be form-encoded")
		return
	}
	params := r.PostForm
	for _, name := range []string{"grant_type", "code", "redirect_uri", "client_id", "code_verifier"} {
		// RFC 6749 §3.2: parameters must not be included more than once.
		if _, ok := single(params, name); !ok {
			tokenError(w, "invalid_request", name+" must be sent at most once")
			return
		}
	}
	switch params.Get("grant_type") {
	case "authorization_code":
	case "":
		tokenError(w, "invalid_request", "grant_type is required")
		return
	default:
		tokenError(w, "unsupported_grant_type", "only grant_type=authorization_code is supported")
		return
	}
	code, redirectURI, clientID, verifier := params.Get("code"), params.Get("redirect_uri"), params.Get("client_id"), params.Get("code_verifier")
	for _, p := range []struct{ name, value string }{
		{"code", code}, {"redirect_uri", redirectURI}, {"client_id", clientID}, {"code_verifier", verifier},
	} {
		if p.value == "" {
			tokenError(w, "invalid_request", p.name+" is required")
			return
		}
	}
	if !validVerifier(verifier) {
		tokenError(w, "invalid_request", "code_verifier must be 43 to 128 unreserved characters")
		return
	}
	now := o.now()
	g, err := o.consumeCode(r.Context(), code, now)
	switch {
	case errors.Is(err, errNoCode):
		o.refuse(w, "unknown or used code", clientID)
		return
	case err != nil:
		o.internalError(w, r, err)
		return
	}
	// Checked after the delete, so the code is gone whatever the outcome.
	var problem string
	switch {
	case g.expiresAt <= now.Unix():
		problem = "expired code"
	case g.clientID != clientID:
		problem = "code issued to another client"
	case g.redirectURI != redirectURI:
		problem = "redirect_uri differs from the authorization request"
	case !pkceMatches(verifier, g.challenge):
		problem = "code_verifier does not match the code_challenge"
	case g.status != rbac.StatusActive:
		problem = "user not active"
	}
	if problem != "" {
		o.refuse(w, problem, clientID)
		return
	}
	resp, err := o.sign(g, now)
	if err != nil {
		o.internalError(w, r, err)
		return
	}
	body, err := json.Marshal(resp)
	if err != nil {
		o.internalError(w, r, fmt.Errorf("token: %w", err))
		return
	}
	writeJSON(w, body)
}

// refuse answers invalid_grant (RFC 6749 §5.2) and logs why, without the
// code. The description stays generic: the app learns only that its grant
// failed.
func (o *OIDC) refuse(w http.ResponseWriter, reason, clientID string) {
	o.logger.Info("token: refused", "reason", reason, "client_id", clientID)
	tokenError(w, "invalid_grant", "the code is invalid, expired, used, or doesn't match this request")
}

// consumeCode deletes the code and returns it with everything signing
// needs, in one write transaction: the delete is the single-use check
// (iam-conventions: DELETE … RETURNING).
func (o *OIDC) consumeCode(ctx context.Context, code string, now time.Time) (grant, error) {
	raw, err := base64.RawURLEncoding.Strict().DecodeString(code)
	if err != nil || len(raw) != codeSize {
		return grant{}, errNoCode
	}
	hash := sha256.Sum256(raw)
	var g grant
	err = o.store.Write(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `
			DELETE FROM auth_codes WHERE code_hash = ?
			RETURNING client_id, redirect_uri, user_sub, scope, nonce, code_challenge, auth_time, expires_at`, hash[:]).
			Scan(&g.clientID, &g.redirectURI, &g.sub, &g.scope, &g.nonce, &g.challenge, &g.authTime, &g.expiresAt)
		if errors.Is(err, sql.ErrNoRows) {
			return errNoCode
		}
		if err != nil {
			return fmt.Errorf("oidc: consume code: %w", err)
		}
		// The code's foreign keys cascade, so the user exists.
		if err := tx.QueryRowContext(ctx, `SELECT username, status FROM users WHERE sub = ?`, g.sub).
			Scan(&g.username, &g.status); err != nil {
			return fmt.Errorf("oidc: code user: %w", err)
		}
		if g.roles, err = clientRoles(ctx, tx, g.sub, g.clientID); err != nil {
			return err
		}
		// The key is read per token, so a CLI rotation applies at once.
		s, err := o.keys.Active(ctx, tx, now)
		if err != nil {
			return err
		}
		g.kid, g.key = s.Kid, s.Key
		return nil
	})
	return g, err
}

// clientRoles returns sub's roles on clientID, sorted and never nil: only
// the requesting client's roles go into tokens and userinfo (PRD §5.5).
func clientRoles(ctx context.Context, tx *sql.Tx, sub, clientID string) ([]string, error) {
	roles := []string{}
	rows, err := tx.QueryContext(ctx, `
		SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id
		WHERE ur.user_sub = ? AND r.client_id = ? ORDER BY r.name`, sub, clientID)
	if err != nil {
		return nil, fmt.Errorf("oidc: roles: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var role string
		if err := rows.Scan(&role); err != nil {
			return nil, fmt.Errorf("oidc: roles: %w", err)
		}
		roles = append(roles, role)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("oidc: roles: %w", err)
	}
	return roles, nil
}

// sign issues the ID token and the access token for g at now.
func (o *OIDC) sign(g grant, now time.Time) (tokenResponse, error) {
	iat := now.Unix()
	exp := now.Add(TokenTTL).Unix()
	idToken, err := signJWT(g.key, g.kid, "", idTokenClaims{
		Issuer: o.issuer, Subject: g.sub, Audience: g.clientID, Expiry: exp, IssuedAt: iat,
		AuthTime: g.authTime, Nonce: g.nonce, PreferredUsername: g.username, Roles: g.roles,
	})
	if err != nil {
		return tokenResponse{}, err
	}
	accessToken, err := signJWT(g.key, g.kid, typAccessToken, accessTokenClaims{
		Issuer: o.issuer, Subject: g.sub, Audience: g.clientID, ClientID: g.clientID, Expiry: exp, IssuedAt: iat,
		JTI: uuid.NewV7().String(), Scope: g.scope, PreferredUsername: g.username, Roles: g.roles,
	})
	if err != nil {
		return tokenResponse{}, err
	}
	return tokenResponse{
		AccessToken: accessToken, TokenType: "Bearer", ExpiresIn: int(TokenTTL / time.Second),
		IDToken: idToken, Scope: g.scope,
	}, nil
}

// signJWT signs claims with RS256 and kid in the header, and typ when it
// is not "" (PRD §5.5).
func signJWT(key *rsa.PrivateKey, kid, typ string, claims any) (string, error) {
	opts := (&jose.SignerOptions{}).WithHeader(jose.HeaderKey("kid"), kid)
	if typ != "" {
		opts = opts.WithType(jose.ContentType(typ))
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, opts)
	if err != nil {
		return "", fmt.Errorf("oidc: signer: %w", err)
	}
	tok, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		return "", fmt.Errorf("oidc: sign: %w", err)
	}
	return tok, nil
}

// validVerifier reports whether v is a well-formed code verifier: 43 to
// 128 characters from [A-Za-z0-9-._~] (RFC 7636 §4.1).
func validVerifier(v string) bool {
	if len(v) < 43 || len(v) > 128 {
		return false
	}
	for i := range len(v) {
		switch b := v[i]; {
		case 'A' <= b && b <= 'Z', 'a' <= b && b <= 'z', '0' <= b && b <= '9', b == '-', b == '.', b == '_', b == '~':
		default:
			return false
		}
	}
	return true
}

// pkceMatches reports whether BASE64URL(SHA256(verifier)) equals the
// stored S256 challenge (RFC 7636 §4.6), in constant time.
func pkceMatches(verifier, challenge string) bool {
	sum := sha256.Sum256([]byte(verifier))
	got := base64.RawURLEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(got), []byte(challenge)) == 1
}

// tokenError writes an RFC 6749 §5.2 error. Every error iam sends from
// /token is a 400: clients don't authenticate (public clients, PRD §5.4),
// so invalid_client never applies.
func tokenError(w http.ResponseWriter, code, description string) {
	body, _ := json.Marshal(map[string]string{"error": code, "error_description": description})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusBadRequest)
	w.Write(body)
}
