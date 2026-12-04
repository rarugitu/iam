package oidc

import (
	"database/sql"
	"fmt"
	"net/http"
	"time"

	"github.com/rarugitu/iam/internal/rbac"
)

// Resume finishes an authorization request that /authorize parked in the
// pending store while the login page ran a passkey ceremony (PRD §5.3,
// §5.4, §7). The login API calls it with its own request r in the same
// request as a successful login, for sub, whose ceremony was at authTime,
// so that ceremony is always newer than the authorization request: it
// satisfies prompt=login and max_age, and an id_token_hint naming someone
// else, without asking again (the app checks sub itself). It returns where
// the browser goes next:
//
//   - the app's redirect URI with code, state and iss, as /authorize would;
//   - iam's error page (reason "expired") for an unknown, used, evicted or
//     expired ID, or one that /authorize stored for another browser: the
//     ID is single use, lives PendingTTL and works only with the
//     BrowserCookieName cookie /authorize set. Another browser's request
//     stays pending;
//   - iam's error page (reason "client" or "redirect_uri") when an admin
//     deleted the client or removed the redirect URI after the request was
//     stored: registrations live in the database and are checked again.
//
// The browser binding stops login CSRF (RFC 9700 §4.7): without it,
// someone who learns a victim's /login?request=<id> URL (from a log, a
// shared screen, a proxy) could sign in there with their own passkey and
// get a code for the victim's PKCE challenge and state, which the victim's
// app would accept, signing the victim in as the attacker. It also stops
// the reverse: a victim sent to the login page of a request the attacker
// started lands on the error page, not on a code for the attacker's PKCE
// challenge.
func (o *OIDC) Resume(r *http.Request, id, sub string, authTime time.Time) (string, error) {
	ctx := r.Context()
	browser, ok := browserKey(r)
	if !ok {
		return errorPageURL(reasonExpired), nil
	}
	req, ok := o.pending.take(id, browser)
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
