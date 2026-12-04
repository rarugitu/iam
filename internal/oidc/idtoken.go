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

// verifyIDToken checks that token is an ID token iam signed and returns its
// sub (id_token_hint, PRD §5.3, §5.4): RS256 with the key its kid names,
// among the keys published now, and iss = the issuer. Access tokens (typ
// at+jwt) are refused. Expiry is not checked: an expired hint is accepted
// when its signature verifies.
func (o *OIDC) verifyIDToken(ctx context.Context, token string) (string, error) {
	tok, err := jwt.ParseSigned(token, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		return "", fmt.Errorf("%w: %w", errBadIDToken, err)
	}
	if len(tok.Headers) != 1 {
		return "", errBadIDToken
	}
	h := tok.Headers[0]
	if typ, _ := h.ExtraHeaders[jose.HeaderType].(string); typ == "at+jwt" {
		return "", fmt.Errorf("%w: an access token", errBadIDToken)
	}
	var infos []keys.Info
	err = o.store.Read(ctx, func(tx *sql.Tx) error {
		var err error
		infos, err = keys.List(ctx, tx, o.now())
		return err
	})
	if err != nil {
		return "", err
	}
	for _, k := range infos {
		if k.Kid != h.KeyID {
			continue
		}
		var claims jwt.Claims
		if err := tok.Claims(k.Public, &claims); err != nil {
			return "", fmt.Errorf("%w: %w", errBadIDToken, err)
		}
		if claims.Issuer != o.issuer || claims.Subject == "" {
			return "", fmt.Errorf("%w: wrong iss or no sub", errBadIDToken)
		}
		return claims.Subject, nil
	}
	return "", fmt.Errorf("%w: unknown kid", errBadIDToken)
}
