package oidc

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/rarugitu/iam/internal/rbac"
)

// Resume finishes an authorization request that /authorize parked in the
// pending store while the login page ran a passkey ceremony (PRD §5.3,
// §5.4, §7). The login API calls it in the same request as a successful
// login, for sub, whose ceremony was at authTime, so that ceremony is
// always newer than the request: it satisfies prompt=login and max_age,
// and an id_token_hint naming someone else, without asking again (the app
// checks sub itself). It returns where the browser goes next:
//
//   - the app's redirect URI with code, state and iss, as /authorize would;
//   - iam's error page (reason "expired") for an unknown, used, evicted or
//     expired ID: the ID is single use and lives PendingTTL;
//   - iam's error page (reason "client" or "redirect_uri") when an admin
//     deleted the client or removed the redirect URI after the request was
//     stored: registrations live in the database and are checked again.
//
// The ID is not bound to the browser that started the request. Binding it
// would add nothing: clients are auto-approved (PRD §5.4), so anyone who
// could send a victim to /login?request=<id> could equally send them to
// /authorize, which issues a code at once for a signed-in user.
func (o *OIDC) Resume(ctx context.Context, id, sub string, authTime time.Time) (string, error) {
	req, ok := o.pending.take(id)
	if !ok {
		return errorPageURL(reasonExpired), nil
	}
	var known, allowed bool
	err := o.store.Read(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM clients WHERE client_id = ?)`, req.ClientID).Scan(&known)
		if err != nil || !known {
			return err
		}
		allowed, err = rbac.RedirectURIAllowed(ctx, tx, req.ClientID, rbac.KindLogin, req.RedirectURI)
		return err
	})
	switch {
	case err != nil:
		return "", fmt.Errorf("oidc: resume: %w", err)
	case !known:
		return errorPageURL(reasonClient), nil
	case !allowed:
		return errorPageURL(reasonRedirectURI), nil
	}
	code, err := o.newCode(ctx, req, sub, authTime)
	if err != nil {
		return "", err
	}
	return o.codeResponse(req, code), nil
}
