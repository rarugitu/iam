package oidc

import (
	"database/sql"
	"fmt"
	"net/http"
	"net/url"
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
//     expired ID, or one that /authorize stored for another browser
//     ("busy" for all of these while the store is being flooded): the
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
	browser, ok := browserKey(r)
	if !ok {
		return errorPageURL(reasonExpired), nil
	}
	req, ok := o.pending.take(id, browser)
	if !ok {
		return errorPageURL(o.gone()), nil
	}
	return o.finish(r, req, sub, authTime)
}

// gone is the error page reason for a request the store didn't return:
// "busy" while it drops live requests to make room, as a flood most likely
// pushed this one out, so the page can say that iam is busy and to start
// again from the app; "expired" otherwise. It is the same for every ID, so
// it can't tell whether another browser's request is still pending.
func (o *OIDC) gone() string {
	if o.pending.busy() {
		return reasonBusy
	}
	return reasonExpired
}

// Hold is Resume for a login whose user has a single passkey (PRD §5.2,
// §12): instead of issuing a code at once, it records that sub signed in
// at authTime for the request and leaves it pending for another
// PendingTTL, so the login page can offer to add a second passkey first.
// It returns "" when it held the request, and otherwise what Resume
// returns: a request with max_age is resumed at once, since the time spent
// on the nudge would age its auth_time, and a gone request gives the
// expired-request page. Continue then issues the code.
func (o *OIDC) Hold(r *http.Request, id, sub string, authTime time.Time) (string, error) {
	browser, ok := browserKey(r)
	if ok && o.pending.hold(id, browser, sub, authTime) {
		return "", nil
	}
	return o.Resume(r, id, sub, authTime)
}

// Continue finishes a request that Hold kept pending, once the user leaves
// the single-passkey nudge. sub is the user of the browser's current
// session; the code carries the auth_time of the ceremony Hold recorded.
// A request Hold didn't record a login for, or recorded another user's
// login for, gives the expired-request page and stays pending: a session
// alone must never satisfy a request that /authorize sent to the login
// page, or it would bypass prompt=login, max_age and id_token_hint.
func (o *OIDC) Continue(r *http.Request, id, sub string) (string, error) {
	browser, ok := browserKey(r)
	if !ok {
		return errorPageURL(reasonExpired), nil
	}
	req, authTime, ok := o.pending.takeHeld(id, browser, sub)
	if !ok {
		return errorPageURL(o.gone()), nil
	}
	return o.finish(r, req, sub, authTime)
}

// Why the login page asks for a passkey (LoginInfo.Reason).
const (
	LoginLoopback  = "loopback"   // the redirect URI is a loopback one, signed in or not
	LoginSignedOut = "signed_out" // the browser had no valid session
	LoginAgain     = "again"      // it had one, but the app asked for a new sign-in
)

// LoginInfo is what the login page shows about an authorization request.
type LoginInfo struct {
	ClientID     string
	RedirectHost string // host, with the port when the redirect URI has one
	Reason       string // LoginLoopback, LoginSignedOut or LoginAgain
}

// LoginInfo returns which app sent the authorization request with the
// given ID, where the sign-in goes and why it needs a passkey, for the
// login page to show: only for a request that waits for r's browser. A
// loopback redirect URI comes first among the reasons: iam can't tie it to
// a program, so the user must recognize it (PRD §5.4). It reports false
// for any other request, and leaves every request pending.
func (o *OIDC) LoginInfo(r *http.Request, id string) (LoginInfo, bool) {
	browser, ok := browserKey(r)
	if !ok {
		return LoginInfo{}, false
	}
	req, ok := o.pending.peek(id, browser)
	if !ok {
		return LoginInfo{}, false
	}
	u, err := url.Parse(req.RedirectURI)
	if err != nil {
		return LoginInfo{}, false
	}
	info := LoginInfo{ClientID: req.ClientID, RedirectHost: u.Host, Reason: LoginSignedOut}
	switch {
	case rbac.IsLoopback(req.RedirectURI):
		info.Reason = LoginLoopback
	case req.SignedIn:
		info.Reason = LoginAgain
	}
	return info, true
}

// finish checks that req's client and redirect URI are still registered
// and returns the app's redirect URI with a new code for sub, or iam's
// error page when an admin removed either.
func (o *OIDC) finish(r *http.Request, req authRequest, sub string, authTime time.Time) (string, error) {
	ctx := r.Context()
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
