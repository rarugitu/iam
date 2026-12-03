package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"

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

// LoginFinish handles POST /api/login/finish (PRD §5.2, §5.3, §5.8): it
// verifies the assertion against the ceremony bound to this browser, then
// in one transaction stores the sign counter, audits login.succeeded, ends
// the session the browser presented (reason=signin) and creates a new one.
// Answers 204 with the session cookie.
//
// Failures: 400 when the ceremony is missing or expired (msgStartAgain) or
// the passkey is unknown or fails verification (msgLoginRejected), 403 when
// the passkey verified but its user is disabled or invited. Unknown
// passkeys go to slog only; failures with a registered passkey and
// inactive users are audited as login.failed (PRD §5.8). A decreasing
// non-zero sign counter is logged, not blocked.
func (a *API) LoginFinish(w http.ResponseWriter, r *http.Request) {
	var req loginFinishRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	var owner *authn.User // set once the lookup finds a registered passkey
	var lookupErr error
	lookup := func(id, userHandle []byte) (webauthn.User, error) {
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
		// Unknown passkey (or a response too broken to name one): slog
		// only, so unauthenticated requests can't add audit entries.
		a.logger.Info("login with unknown passkey rejected", "client_ip", r.RemoteAddr, "err", err)
		writeError(w, http.StatusBadRequest, msgLoginRejected)
		return
	case errors.Is(err, authn.ErrCeremonyFailed):
		a.logger.Info("login passkey rejected", "user", owner.Sub, "err", err)
		if err := a.log.Write(ctx, a.store, func(tx *audit.Tx) error {
			return authn.LoginRejected(ctx, tx, r.RemoteAddr, owner.Sub)
		}); err != nil {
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
	w.WriteHeader(http.StatusNoContent)
}
