package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/authn"
	"github.com/rarugitu/iam/internal/session"
)

// Messages the login page shows. An unknown passkey and one that fails
// verification get the same message.
const (
	msgLoginRejected = "This passkey could not be verified. Use a passkey registered with iam."
	msgNotActive     = "This account is not active. Ask an administrator."
)

type loginBeginResponse struct {
	// Options is the argument for navigator.credentials.get
	// ({"publicKey": {...}}, binary fields base64url, no allowCredentials).
	Options *protocol.CredentialAssertion `json:"options"`
}

type loginFinishRequest struct {
	// Credential is the PublicKeyCredential from navigator.credentials.get
	// as JSON (toJSON(), binary fields base64url).
	Credential json.RawMessage `json:"credential"`
	// Request is the pending authorization request the login page was
	// opened for (/login?request=<id>); "" for a plain sign-in.
	Request string `json:"request"`
}

type loginFinishResponse struct {
	// Redirect is where the browser goes next: the app's redirect URI
	// with a code, or iam's error page. Empty when Nudge is set.
	Redirect string `json:"redirect,omitempty"`
	// Nudge says the user has a single passkey: the login page offers to
	// add a second one, then calls /api/login/continue (PRD §5.2).
	Nudge bool `json:"nudge,omitempty"`
}

// LoginBegin handles POST /api/login/begin (PRD §5.2): it starts a
// usernameless login ceremony bound to this browser and returns the options
// for navigator.credentials.get. The request body is ignored.
func (a *API) LoginBegin(w http.ResponseWriter, r *http.Request) {
	opts, err := a.ceremonies.BeginLogin(w, r)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, loginBeginResponse{Options: opts})
}

// loginRequestResponse names the app a loopback authorization request
// signs in to; both fields are empty for any other request.
type loginRequestResponse struct {
	ClientID     string `json:"client_id,omitempty"`
	RedirectHost string `json:"redirect_host,omitempty"`
}

// LoginRequest handles GET /api/login/request?request=<id> (PRD §5.4): for
// a pending authorization request with a loopback redirect URI, which
// always needs a passkey ceremony because iam can't tell which program
// listens there, it returns the client_id and the redirect host for the
// login page to show. Any other request, including an unknown, expired or
// other browser's one, gets an empty object: the page then shows nothing
// extra, and finishing the login reports an expired request as before.
func (a *API) LoginRequest(w http.ResponseWriter, r *http.Request) {
	var resp loginRequestResponse
	if id := r.URL.Query().Get("request"); id != "" {
		if client, host, ok := a.pending.Loopback(r, id); ok {
			resp = loginRequestResponse{ClientID: client, RedirectHost: host}
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

// LoginFinish handles POST /api/login/finish (PRD §5.2, §5.3, §5.8): it
// verifies the assertion against the ceremony bound to this browser, then
// in one transaction stores the sign counter, audits login.succeeded, ends
// the session the browser presented (reason=signin) and creates a new one.
// Answers 204 with the session cookie. With a request ID it then resumes
// that authorization request (PRD §5.4, §7) and answers 200 with
// loginFinishResponse; a failed login leaves the request pending, so the
// user can try again. Users with a single passkey would otherwise go
// straight back to the app and never see the §5.2 prompt to add another,
// so for them the request is held instead ({"nudge": true}) and
// ContinueLogin issues the code once they leave the prompt (PRD §5.2,
// §12); not for a request with max_age, whose auth_time would age. Only the browser that sent the request to
// /authorize can resume it (oidc.BrowserCookieName); any other gets the
// expired-request error page after signing in.
//
// Failures: 400 when the ceremony is missing or expired (msgStartAgain) or
// the passkey is unknown, fails verification or is refused
// (msgLoginRejected), 403 when the passkey verified but its user is
// disabled or invited. Only failures where the assertion verified against
// the registered passkey (inactive user, ErrPasskeyRefused) are audited as
// login.failed; every other failure goes to slog only, with the sub the
// request claimed, because unauthenticated requests can't add audit
// entries (PRD §5.8, §6). A decreasing non-zero sign counter is logged,
// not blocked.
func (a *API) LoginFinish(w http.ResponseWriter, r *http.Request) {
	var req loginFinishRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	var owner *authn.User // set once the lookup finds a registered passkey
	var credID []byte     // the credential ID the lookup was asked for
	var lookupErr error
	lookup := func(id, userHandle []byte) (webauthn.User, error) {
		credID = id
		lookupErr = a.store.Read(ctx, func(tx *sql.Tx) error {
			var err error
			owner, err = authn.PasskeyOwner(ctx, tx, id, userHandle)
			return err
		})
		if lookupErr != nil {
			return nil, lookupErr
		}
		return owner, nil
	}
	_, cred, err := a.ceremonies.FinishLogin(w, r, req.Credential, lookup)
	switch {
	case lookupErr != nil && !errors.Is(lookupErr, authn.ErrUnknownPasskey):
		a.internalError(w, r, lookupErr)
		return
	case errors.Is(err, authn.ErrNoCeremony):
		writeError(w, http.StatusBadRequest, msgStartAgain)
		return
	case errors.Is(err, authn.ErrCeremonyFailed) && owner == nil:
		// Unknown passkey (or a response too broken to name one).
		a.logger.Info("login with unknown passkey rejected", "client_ip", r.RemoteAddr, "err", err)
		writeError(w, http.StatusBadRequest, msgLoginRejected)
		return
	case errors.Is(err, authn.ErrCeremonyFailed):
		// A registered credential ID and its owner's user handle, but
		// nothing verified: anyone who knows both can send this.
		a.logger.Info("login with registered passkey rejected", "client_ip", r.RemoteAddr,
			"claimed_user", owner.Sub, "err", err)
		writeError(w, http.StatusBadRequest, msgLoginRejected)
		return
	case errors.Is(err, authn.ErrPasskeyRefused):
		a.logger.Info("verified passkey refused", "user", owner.Sub, "err", err)
		err := a.log.Write(ctx, a.store, func(tx *audit.Tx) error {
			return authn.LoginRefused(ctx, tx, r.RemoteAddr, owner.Sub, credID)
		})
		if err != nil && !errors.Is(err, authn.ErrUnknownPasskey) {
			a.internalError(w, r, err)
			return
		}
		writeError(w, http.StatusBadRequest, msgLoginRejected)
		return
	case err != nil:
		a.internalError(w, r, err)
		return
	}
	if cred.Authenticator.CloneWarning {
		a.logger.Warn("passkey sign counter did not increase; possible cloned authenticator",
			"user", owner.Sub, "stored", cred.Authenticator.SignCount)
	}

	now := a.now()
	var id string
	refused := false
	err = a.log.Write(ctx, a.store, func(tx *audit.Tx) error {
		err := authn.Login(ctx, tx, r.RemoteAddr, owner.Sub, cred)
		if errors.Is(err, authn.ErrUserNotActive) {
			refused = true // commit the login.failed entry
			return nil
		}
		if err != nil {
			return err
		}
		if c, err := r.Cookie(session.CookieName); err == nil {
			by := audit.Actor{ID: owner.Sub, ClientIP: r.RemoteAddr}
			if err := session.End(ctx, tx, by, c.Value, "signin"); err != nil && !errors.Is(err, session.ErrNoSession) {
				return err
			}
		}
		id, err = session.Create(ctx, tx.Tx, now, owner.Sub)
		return err
	})
	switch {
	case errors.Is(err, authn.ErrUnknownPasskey):
		// Removed between the ceremony and now.
		a.logger.Info("login passkey removed during the ceremony", "user", owner.Sub)
		writeError(w, http.StatusBadRequest, msgLoginRejected)
		return
	case err != nil:
		a.internalError(w, r, err)
		return
	case refused:
		writeError(w, http.StatusForbidden, msgNotActive)
		return
	}
	http.SetCookie(w, session.Cookie(id, now))
	if req.Request == "" {
		w.WriteHeader(http.StatusNoContent)
		return
	}
	// The session's auth_time, to the second (session.Create).
	authTime := time.Unix(now.Unix(), 0)
	resume := a.pending.Resume
	if len(owner.Credentials) == 1 {
		resume = a.pending.Hold
	}
	loc, err := resume(r, req.Request, owner.Sub, authTime)
	if err != nil {
		// Signed in, but no code: the app can start again.
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, loginFinishResponse{Redirect: loc, Nudge: loc == ""})
}

type continueLoginRequest struct {
	// Request is the authorization request the login page held for the
	// single-passkey nudge.
	Request string `json:"request"`
}

// ContinueLogin handles POST /api/login/continue {request} (PRD §5.2,
// §5.4): the login page calls it when the user leaves the single-passkey
// nudge, by adding a passkey or by choosing to continue. It finishes the
// request LoginFinish held for this browser and this session's user, with
// that login's auth_time, and answers 200 with loginFinishResponse. A
// request the user didn't just sign in for on the login page gives the
// expired-request page, so a session alone never answers prompt=login,
// max_age or id_token_hint.
func (a *API) ContinueLogin(w http.ResponseWriter, r *http.Request, by audit.Actor) {
	var req continueLoginRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	loc, err := a.pending.Continue(r, req.Request, by.ID)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, loginFinishResponse{Redirect: loc})
}
