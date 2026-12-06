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

// AdminHandler is an /api/admin/* handler. It runs only after Admin has
// checked the request, and by is the signed-in admin making it, for the
// audit entries.
type AdminHandler func(w http.ResponseWriter, r *http.Request, by audit.Actor)

// errNotAdmin: the actor of an admin change no longer holds admin on iam
// (adminWrite).
var errNotAdmin = errors.New("api: not an admin")

// Admin guards an admin handler (PRD §5.6, §5.7): on every request it
// requires a live session (401 otherwise, clearing a dead cookie) of an
// active user holding admin on iam (403 otherwise). Nothing is cached, so
// revoking the role or disabling the admin takes effect on the next
// request. Admin handlers have their own type, so internal/server can't
// register one without this guard. The guard's checks are transactions of
// their own, so a handler that changes something checks again in the
// transaction that makes the change (adminWrite).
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
			writeError(w, http.StatusForbidden, codeNotAdmin)
			return
		}
		h(w, r, audit.Actor{ID: sub, ClientIP: r.RemoteAddr})
	}
}

// adminWrite runs fn in an audited write transaction for an admin handler.
// Inside that transaction it first checks again what Admin checked before
// the handler ran: the session r presents is still by's
// (session.ErrNoSession otherwise) and by is still an active admin
// (errNotAdmin). Without it, a request that was already past the guard
// would still commit its change after the admin was signed out, disabled,
// re-enrolled or lost the role (PRD §5.3: sessions are instantly revocable;
// §5.6: admin is checked on every request). A refused change stores and
// audits nothing.
func (a *API) adminWrite(r *http.Request, by audit.Actor, fn func(tx *audit.Tx) error) error {
	ctx := r.Context()
	return a.log.Write(ctx, a.store, func(tx *audit.Tx) error {
		if err := session.Held(ctx, tx.Tx, by.ID, presentedSession(r)); err != nil {
			return err
		}
		admin, err := rbac.IsAdmin(ctx, tx.Tx, by.ID)
		if err != nil {
			return err
		}
		if !admin {
			return errNotAdmin
		}
		return fn(tx)
	})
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
		writeError(w, http.StatusUnauthorized, codeSignIn)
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
		writeError(w, http.StatusUnauthorized, codeSignIn)
	case errors.Is(err, errNotAdmin):
		// The admin lost the role or was disabled since the guard checked.
		writeError(w, http.StatusForbidden, codeNotAdmin)
	case errors.Is(err, rbac.ErrNotFound):
		writeError(w, http.StatusNotFound, codeNotFound)
	case errors.Is(err, rbac.ErrInvalidUsername):
		writeError(w, http.StatusBadRequest, codeInvalidUsername)
	case errors.Is(err, rbac.ErrUsernameTaken):
		writeError(w, http.StatusConflict, codeUsernameTaken)
	case errors.Is(err, rbac.ErrInvalidTransition):
		writeError(w, http.StatusConflict, codeWrongStatus)
	case errors.Is(err, rbac.ErrLastAdmin):
		writeError(w, http.StatusConflict, codeLastAdmin)
	case errors.Is(err, authn.ErrLastPasskey):
		writeError(w, http.StatusConflict, codeOnlyPasskey)
	case errors.Is(err, authn.ErrLinkDisabledUser):
		writeError(w, http.StatusConflict, codeLinkDisabled)
	case errors.Is(err, rbac.ErrExists):
		writeError(w, http.StatusConflict, codeExists)
	case errors.Is(err, rbac.ErrBuiltIn):
		writeError(w, http.StatusConflict, codeBuiltIn)
	case errors.Is(err, rbac.ErrInvalidClientID):
		writeError(w, http.StatusBadRequest, codeInvalidClientID)
	case errors.Is(err, rbac.ErrInvalidRoleName):
		writeError(w, http.StatusBadRequest, codeInvalidRoleName)
	case errors.Is(err, rbac.ErrInvalidRedirectURI):
		writeError(w, http.StatusBadRequest, codeInvalidURI)
	default:
		a.internalError(w, r, err)
	}
}
