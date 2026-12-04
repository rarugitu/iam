package api

import (
	"errors"
	"net/http"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/session"
)

// logoutRequest is what the logout confirmation page (PRD §5.7) carries
// over from /logout: the post-logout redirect /logout accepted, if any.
type logoutRequest struct {
	ClientID              string `json:"client_id"`
	PostLogoutRedirectURI string `json:"post_logout_redirect_uri"`
	State                 string `json:"state"`
}

type logoutResponse struct {
	Redirect string `json:"redirect"`
}

// Logout is the confirmation step of RP-initiated logout (PRD §5.3): the
// user pressed "Sign out" on the page /logout sent them to. It ends the
// session the browser presents, audited as session.ended reason=logout,
// clears the cookie and answers 200 {"redirect": <url>}: the app's
// post-logout redirect URI with state when the request names a registered
// one (checked again by oidc), otherwise iam's signed-out page. Without a
// live session there is nothing to end and the answer is the same, never
// 401. CrossOriginProtection on /api/* (PRD §6) is what keeps other sites,
// including same-site apps, from confirming for the user.
func (a *API) Logout(w http.ResponseWriter, r *http.Request) {
	var req logoutRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	loc, err := a.logoutRedirect(ctx, req.ClientID, req.PostLogoutRedirectURI, req.State)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	c, err := r.Cookie(session.CookieName)
	if err != nil {
		writeJSON(w, http.StatusOK, logoutResponse{Redirect: loc})
		return
	}
	sess, err := session.Get(ctx, a.store, a.now(), r)
	switch {
	case errors.Is(err, session.ErrNoSession):
	case err != nil:
		a.internalError(w, r, err)
		return
	default:
		by := audit.Actor{ID: sess.UserSub, ClientIP: r.RemoteAddr}
		err := a.log.Write(ctx, a.store, func(tx *audit.Tx) error {
			return session.End(ctx, tx, by, c.Value, "logout")
		})
		if err != nil && !errors.Is(err, session.ErrNoSession) {
			a.internalError(w, r, err)
			return
		}
	}
	http.SetCookie(w, session.ClearCookie())
	writeJSON(w, http.StatusOK, logoutResponse{Redirect: loc})
}
