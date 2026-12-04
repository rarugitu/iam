package api

import (
	"database/sql"
	"errors"
	"net/http"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/authn"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/session"
)

// Messages for the admin API. Errors the admin can act on get their own
// text; internals never reach the response.
const (
	msgSignIn          = "Please sign in."
	msgNotAdmin        = "This needs the admin role on iam."
	msgNotFound        = "Not found. It may have been deleted."
	msgInvalidUsername = "A username is 1-64 characters: lowercase letters, digits, dot, underscore and hyphen."
	msgUsernameTaken   = "That username is taken."
	msgWrongStatus     = "Not possible in the user's current status."
	msgLastAdmin       = "The last active admin can't be disabled, deleted or lose the admin role."
	msgLinkDisabled    = "Disabled users can't get a link. Re-enable the user first."
	msgOnlyPasskey     = "This is the user's only passkey, so it can't be removed. If they lost it, issue a re-enroll link instead; if it may be stolen, disable the user first."
	msgExists          = "That already exists."
	msgBuiltIn         = "The built-in client iam and its admin role can't be changed."
	msgInvalidClientID = "A client_id is 1-64 characters: lowercase letters, digits, dot, underscore and hyphen; not . or .."
	msgInvalidRoleName = "A role name is 1-64 characters: lowercase letters, digits, dot, underscore and hyphen; not . or .."
	msgInvalidURI      = "A redirect URI must be an absolute https URI with a lowercase host, or http on 127.0.0.1, [::1] or localhost; no user info, fragment, wildcard or spaces."
)

// AdminHandler is an /api/admin/* handler. It runs only after Admin has
// checked the request, and by is the signed-in admin making it, for the
// audit entries.
type AdminHandler func(w http.ResponseWriter, r *http.Request, by audit.Actor)

// Admin guards an admin handler (PRD §5.6, §5.7): on every request it
// requires a live session (401 otherwise, clearing a dead cookie) of an
// active user holding admin on iam (403 otherwise). Nothing is cached, so
// revoking the role or disabling the admin takes effect on the next
// request. Admin handlers have their own type, so internal/server can't
// register one without this guard.
func (a *API) Admin(h AdminHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ctx := r.Context()
		sub, ok := a.signedIn(w, r)
		if !ok {
			return
		}
		var admin bool
		if err := a.store.Read(ctx, func(tx *sql.Tx) error {
			var err error
			admin, err = rbac.IsAdmin(ctx, tx, sub)
			return err
		}); err != nil {
			a.internalError(w, r, err)
			return
		}
		if !admin {
			writeError(w, http.StatusForbidden, msgNotAdmin)
			return
		}
		h(w, r, audit.Actor{ID: sub, ClientIP: r.RemoteAddr})
	}
}

// signedIn returns the user of r's live session (an active user; the
// request counts as activity, PRD §5.3). Otherwise it answers 401, clearing
// a dead cookie, or 500, and returns false.
func (a *API) signedIn(w http.ResponseWriter, r *http.Request) (string, bool) {
	sess, ok := a.liveSession(w, r)
	return sess.UserSub, ok
}

// liveSession is signedIn returning the whole session, for handlers that
// describe it (Me, NAV §5.3).
func (a *API) liveSession(w http.ResponseWriter, r *http.Request) (session.Session, bool) {
	sess, err := session.Get(r.Context(), a.store, a.now(), r)
	if errors.Is(err, session.ErrNoSession) {
		if _, err := r.Cookie(session.CookieName); err == nil {
			http.SetCookie(w, session.ClearCookie())
		}
		writeError(w, http.StatusUnauthorized, msgSignIn)
		return session.Session{}, false
	}
	if err != nil {
		a.internalError(w, r, err)
		return session.Session{}, false
	}
	return sess, true
}

// adminError maps an error from rbac, authn or session to a response.
// Anything unexpected is a logged 500.
func (a *API) adminError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, session.ErrNoSession):
		// The admin's session ended since the guard checked it.
		writeError(w, http.StatusUnauthorized, msgSignIn)
	case errors.Is(err, rbac.ErrNotFound):
		writeError(w, http.StatusNotFound, msgNotFound)
	case errors.Is(err, rbac.ErrInvalidUsername):
		writeError(w, http.StatusBadRequest, msgInvalidUsername)
	case errors.Is(err, rbac.ErrUsernameTaken):
		writeError(w, http.StatusConflict, msgUsernameTaken)
	case errors.Is(err, rbac.ErrInvalidTransition):
		writeError(w, http.StatusConflict, msgWrongStatus)
	case errors.Is(err, rbac.ErrLastAdmin):
		writeError(w, http.StatusConflict, msgLastAdmin)
	case errors.Is(err, authn.ErrLastPasskey):
		writeError(w, http.StatusConflict, msgOnlyPasskey)
	case errors.Is(err, authn.ErrLinkDisabledUser):
		writeError(w, http.StatusConflict, msgLinkDisabled)
	case errors.Is(err, rbac.ErrExists):
		writeError(w, http.StatusConflict, msgExists)
	case errors.Is(err, rbac.ErrBuiltIn):
		writeError(w, http.StatusConflict, msgBuiltIn)
	case errors.Is(err, rbac.ErrInvalidClientID):
		writeError(w, http.StatusBadRequest, msgInvalidClientID)
	case errors.Is(err, rbac.ErrInvalidRoleName):
		writeError(w, http.StatusBadRequest, msgInvalidRoleName)
	case errors.Is(err, rbac.ErrInvalidRedirectURI):
		writeError(w, http.StatusBadRequest, msgInvalidURI)
	default:
		a.internalError(w, r, err)
	}
}
