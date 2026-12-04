package oidc

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/rarugitu/iam/internal/keys"
)

var errBadIDToken = errors.New("oidc: ID token not issued by iam")

// idTokenHint is what a verified id_token_hint tells iam.
type idTokenHint struct {
	Sub      string
	Audience []string
	ClientID string // its aud when that is exactly one client; "" otherwise
}

// verifyIDToken checks that token is an ID token iam signed and returns its
// sub and client (id_token_hint, PRD §5.3, §5.4): RS256 with the key its
// kid names, among the keys published now, and iss = the issuer. Access
// tokens (typ at+jwt) are refused. Expiry is not checked: an expired hint
// is accepted when its signature verifies. Only errors wrapping
// errBadIDToken mean "not iam's ID token"; any other error (reading the
// keys failed) says nothing about the token.
func (o *OIDC) verifyIDToken(ctx context.Context, token string) (idTokenHint, error) {
	tok, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return idTokenHint{}, fmt.Errorf("%w: %w", errBadIDToken, err)
	}
	if len(tok.Headers) != 1 {
		return idTokenHint{}, errBadIDToken
	}
	h := tok.Headers[0]
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); typ == "at+jwt" {
		return idTokenHint{}, fmt.Errorf("%w: an access token", errBadIDToken)
	}
	var infos []keys.Info
	err = o.store.Read(ctx, func(tx *sql.Tx) error {
		var err error
		infos, err = keys.List(ctx, tx, o.now())
		return err
	})
	if err != nil {
		return idTokenHint{}, err
	}
	for _, k := range infos {
		if k.Kid != h.KeyID {
			continue
		}
		var claims jwt.Claims
		if err := tok.Claims(k.Public, &claims); err != nil {
			return idTokenHint{}, fmt.Errorf("%w: %w", errBadIDToken, err)
		}
		if claims.Issuer != o.issuer || claims.Subject == "" {
			return idTokenHint{}, fmt.Errorf("%w: wrong iss or no sub", errBadIDToken)
		}
		hint := idTokenHint{Sub: claims.Subject, Audience: claims.Audience}
		if len(claims.Audience) == 1 {
			hint.ClientID = claims.Audience[0]
		}
		return hint, nil
	}
	return idTokenHint{}, fmt.Errorf("%w: unknown kid", errBadIDToken)
}
