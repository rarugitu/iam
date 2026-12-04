package oidc

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/session"
)

// The web UI's logout pages (PRD §5.7, web/src/App.tsx).
const (
	// ConfirmLogoutPath asks the user whether to sign out. It carries the
	// checked client_id, post_logout_redirect_uri and state in its query
	// and confirms through POST /api/logout, which checks them again.
	ConfirmLogoutPath = "/sign-out"
	// SignedOutPath is where a logout ends without an app to return to.
	SignedOutPath = "/signed-out"
)

// Logout handles RP-initiated logout on /logout, GET (query) and POST
// (form body) (PRD §5.3, OpenID Connect RP-Initiated Logout 1.0 §2-§3):
//
//   - id_token_hint must be an ID token iam signed; an expired one is
//     accepted, and one that can't be verified counts as missing. A store
//     error while checking it is a 500, never "missing".
//   - The browser returns to post_logout_redirect_uri, with state, only when
//     it exactly matches a post-logout URI registered for the client named
//     by client_id or by the hint's aud, and they agree when both are
//     sent (client_id is among the hint's aud); otherwise it goes to iam's signed-out page. A repeated
//     parameter, or an unreadable request, counts as missing.
//   - With a live session and a hint for its user, the session ends at
//     once. With a live session and no such hint the browser goes to the
//     confirmation page, so a cross-site link can't sign anyone out
//     (PRD §6). Without a live session there is nothing to end.
//   - A POST without the session cookie is answered with a redirect to the
//     same request as a GET: a cross-site form POST carries no SameSite=Lax
//     cookie, and the GET does.
//
// Only the iam session ends (no back-channel logout); apps notice at
// their next renewal. Every response is a bare redirect.
func (o *OIDC) Logout(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodHead {
		// The GET pattern also matches HEAD; a HEAD must not end sessions.
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	ctx := r.Context()
	params, ok := authorizeParams(r)
	if !ok {
		params = nil // unreadable: as if nothing was sent
	}
	if _, err := r.Cookie(session.CookieName); err != nil && r.Method == http.MethodPost {
		// A form POST from an app on another site arrives without the
		// SameSite=Lax session cookie, so iam can't tell whether there is
		// a session to end. Browsers send Lax cookies on a top-level GET,
		// so repeat the request as one.
		redirect(w, r, "/logout"+logoutQuery(params))
		return
	}
	repeated := false // a repeated client_id, URI or state: no redirect
	get := func(name string) string {
		v, ok := single(params, name)
		repeated = repeated || (!ok && name != "id_token_hint")
		return v // "" when repeated
	}
	var hint idTokenHint
	if tok := get("id_token_hint"); tok != "" {
		var err error
		hint, err = o.verifyIDToken(ctx, tok)
		switch {
		case errors.Is(err, errBadIDToken):
			o.logger.Info("logout: id_token_hint ignored", "err", err)
		case err != nil:
			o.internalError(w, r, err)
			return
		}
	}
	clientID := get("client_id")
	switch {
	case len(hint.Audience) == 0:
	case clientID == "":
		clientID = hint.ClientID
	case !slices.Contains(hint.Audience, clientID):
		o.logger.Info("logout: client_id and id_token_hint disagree; no redirect")
		clientID = ""
	}
	uri, state := get("post_logout_redirect_uri"), get("state")
	if repeated {
		clientID = ""
	}
	loc, toApp, err := o.postLogout(ctx, clientID, uri, state)
	if err != nil {
		o.internalError(w, r, err)
		return
	}

	sess, err := session.Get(ctx, o.store, o.now(), r)
	switch {
	case errors.Is(err, session.ErrNoSession):
		if _, cerr := r.Cookie(session.CookieName); cerr == nil {
			http.SetCookie(w, session.ClearCookie())
		}
		redirect(w, r, loc)
		return
	case err != nil:
		o.internalError(w, r, err)
		return
	}
	if hint.Sub == "" || hint.Sub != sess.UserSub {
		confirm := ConfirmLogoutPath
		if toApp {
			q := url.Values{"client_id": {clientID}, "post_logout_redirect_uri": {uri}}
			if state != "" {
				q.Set("state", state)
			}
			confirm += "?" + q.Encode()
		}
		redirect(w, r, confirm)
		return
	}
	c, _ := r.Cookie(session.CookieName) // present: session.Get found it
	by := audit.Actor{ID: sess.UserSub, ClientIP: r.RemoteAddr}
	err = o.log.Write(ctx, o.store, func(tx *audit.Tx) error {
		return session.End(ctx, tx, by, c.Value, "logout")
	})
	if err != nil && !errors.Is(err, session.ErrNoSession) {
		o.internalError(w, r, err)
		return
	}
	http.SetCookie(w, session.ClearCookie())
	redirect(w, r, loc)
}

// logoutQuery is the query of a GET /logout carrying the logout
// parameters of params, repeated ones included, so that the GET reaches
// the same decisions; "" when there are none.
func logoutQuery(params url.Values) string {
	q := url.Values{}
	for _, name := range []string{"id_token_hint", "client_id", "post_logout_redirect_uri", "state"} {
		if v := params[name]; len(v) > 0 {
			q[name] = v
		}
	}
	if len(q) == 0 {
		return ""
	}
	return "?" + q.Encode()
}

// PostLogoutRedirect is where the browser goes after the user confirmed a
// logout on the confirmation page (POST /api/logout): the app's
// post-logout redirect URI with state, or iam's signed-out page (see
// Logout). It checks clientID, uri and state again, since anyone can
// write them into the confirmation page's URL.
func (o *OIDC) PostLogoutRedirect(ctx context.Context, clientID, uri, state string) (string, error) {
	loc, _, err := o.postLogout(ctx, clientID, uri, state)
	return loc, err
}

// postLogout returns uri with state, and true, when uri is a post-logout
// redirect URI registered for clientID (exact match, PRD §5.3) and state
// is at most maxEchoed bytes; otherwise SignedOutPath and false.
func (o *OIDC) postLogout(ctx context.Context, clientID, uri, state string) (string, bool, error) {
	if clientID == "" || uri == "" || len(state) > maxEchoed || !rbac.ValidClientID(clientID) {
		return SignedOutPath, false, nil
	}
	var allowed bool
	err := o.store.Read(ctx, func(tx *sql.Tx) error {
		var err error
		allowed, err = rbac.RedirectURIAllowed(ctx, tx, clientID, rbac.KindPostLogout, uri)
		return err
	})
	switch {
	case err != nil:
		return "", false, fmt.Errorf("oidc: logout: %w", err)
	case !allowed:
		return SignedOutPath, false, nil
	case state == "":
		return uri, true, nil
	}
	return withQuery(uri, url.Values{"state": {state}}), true, nil
}
