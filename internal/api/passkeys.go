package api

import (
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"
	"strconv"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/authn"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/session"
)

// My passkeys (PRD §5.2, §5.7): a signed-in user lists, adds, renames and
// removes their own passkeys. Passkeys are named by their row ID ({id}),
// never by credential ID. Every change is audited with the user as actor
// (PRD §5.8).

// SelfHandler is a handler for the signed-in user's own data. It runs only
// after SignedIn has found a live session, and by is that user.
type SelfHandler func(w http.ResponseWriter, r *http.Request, by audit.Actor)

// SignedIn guards a SelfHandler: it requires a live session of an active
// user on every request (401 otherwise, clearing a dead cookie). The check
// is a transaction of its own, so a handler that changes something checks
// again in the transaction that makes the change (selfWrite).
func (a *API) SignedIn(h SelfHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		sub, ok := a.signedIn(w, r)
		if !ok {
			return
		}
		h(w, r, audit.Actor{ID: sub, ClientIP: r.RemoteAddr})
	}
}

type myPasskeysResponse struct {
	Username string        `json:"username"`
	Passkeys []passkeyJSON `json:"passkeys"`
}

// MyPasskeys handles GET /api/passkeys: the user's name and passkeys,
// oldest first.
func (a *API) MyPasskeys(w http.ResponseWriter, r *http.Request, by audit.Actor) {
	ctx := r.Context()
	var u rbac.User
	var keys []authn.Passkey
	if err := a.store.Read(ctx, func(tx *sql.Tx) error {
		var err error
		if u, err = rbac.GetUser(ctx, tx, by.ID); err != nil {
			return err
		}
		keys, err = authn.ListPasskeys(ctx, tx, by.ID)
		return err
	}); err != nil {
		a.selfError(w, r, err)
		return
	}
	resp := myPasskeysResponse{Username: u.Username, Passkeys: make([]passkeyJSON, len(keys))}
	for i, k := range keys {
		resp.Passkeys[i] = toPasskeyJSON(k)
	}
	writeJSON(w, http.StatusOK, resp)
}

type addPasskeyBeginResponse struct {
	// Options is the argument for navigator.credentials.create, with the
	// user's passkeys as excludeCredentials.
	Options *protocol.CredentialCreation `json:"options"`
}

// AddPasskeyBegin handles POST /api/passkeys/begin: it starts a
// registration ceremony for the user with their passkeys as
// excludeCredentials (PRD §5.2). 409 when they already have MaxPasskeys.
// The request body is ignored.
func (a *API) AddPasskeyBegin(w http.ResponseWriter, r *http.Request, by audit.Actor) {
	u, err := a.registrant(r, by.ID)
	if err != nil {
		a.selfError(w, r, err)
		return
	}
	if len(u.Credentials) >= authn.MaxPasskeys {
		a.selfError(w, r, authn.ErrTooManyPasskeys)
		return
	}
	opts, err := a.ceremonies.BeginRegistration(w, r, u)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, addPasskeyBeginResponse{Options: opts})
}

type addPasskeyFinishRequest struct {
	// Credential is the PublicKeyCredential from navigator.credentials.create
	// as JSON (toJSON(), binary fields base64url).
	Credential json.RawMessage `json:"credential"`
	// Name is the new passkey's name in the page's language (LANG §5.9).
	Name string `json:"name"`
}

// AddPasskeyFinish handles POST /api/passkeys/finish: it verifies the new
// passkey against the ceremony bound to this browser, which must have been
// started for this user, stores it and answers 201 {passkey} (PRD §5.2).
// 400 for a missing or bad name (LANG §5.9), and when the ceremony is
// missing or expired or the passkey is rejected,
// 409 for a passkey already registered (even when its ceremony is used
// up: refuseUnlessStored) or one too many.
func (a *API) AddPasskeyFinish(w http.ResponseWriter, r *http.Request, by audit.Actor) {
	var req addPasskeyFinishRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	// A bad name is refused before the ceremony is used up (LANG §5.9).
	if !authn.ValidPasskeyName(req.Name) {
		writeError(w, http.StatusBadRequest, codeInvalidPasskeyName)
		return
	}
	ctx := r.Context()
	u, err := a.registrant(r, by.ID)
	if err != nil {
		a.selfError(w, r, err)
		return
	}
	cred, err := a.ceremonies.FinishRegistration(w, r, u, req.Credential)
	if errors.Is(err, authn.ErrNoCeremony) {
		a.refuseUnlessStored(w, r, req.Credential, http.StatusBadRequest, noCeremony(err))
		return
	}
	if err != nil {
		a.selfError(w, r, err)
		return
	}
	var k authn.Passkey
	if err := a.selfWrite(r, by, func(tx *audit.Tx) error {
		var err error
		k, err = authn.AddPasskey(ctx, tx, by, a.now(), cred, req.Name)
		return err
	}); err != nil {
		a.selfError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		Passkey passkeyJSON `json:"passkey"`
	}{toPasskeyJSON(k)})
}

type renamePasskeyRequest struct {
	Name string `json:"name"`
}

// RenamePasskey handles PUT /api/passkeys/{id} {name} (PRD §5.2). 400 for
// an invalid name, 404 unless the passkey is the user's.
func (a *API) RenamePasskey(w http.ResponseWriter, r *http.Request, by audit.Actor) {
	var req renamePasskeyRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	id, ok := passkeyID(w, r)
	if !ok {
		return
	}
	a.selfChange(w, r, by, func(tx *audit.Tx) error {
		return authn.RenamePasskey(r.Context(), tx, by, by.ID, id, req.Name)
	})
}

// RemoveMyPasskey handles DELETE /api/passkeys/{id} (PRD §5.2). 404 unless
// the passkey is the user's, 409 for their last one. The user's other
// sessions end with it; this browser's stays.
func (a *API) RemoveMyPasskey(w http.ResponseWriter, r *http.Request, by audit.Actor) {
	id, ok := passkeyID(w, r)
	if !ok {
		return
	}
	a.selfChange(w, r, by, func(tx *audit.Tx) error {
		return authn.RemoveOwnPasskey(r.Context(), tx, by, id, presentedSession(r))
	})
}

// presentedSession is the session ID r's cookie carries, "" without one:
// the session making a change, which survives the change (PRD §5.2). The
// guards (SignedIn, Admin) have already checked it is live. Never log it.
func presentedSession(r *http.Request) string {
	c, err := r.Cookie(session.CookieName)
	if err != nil {
		return ""
	}
	return c.Value
}

func (a *API) registrant(r *http.Request, sub string) (*authn.User, error) {
	ctx := r.Context()
	var u *authn.User
	err := a.store.Read(ctx, func(tx *sql.Tx) error {
		var err error
		u, err = authn.Registrant(ctx, tx, sub)
		return err
	})
	return u, err
}

// passkeyID parses the {id} path value; anything but a decimal row ID is
// 404.
func passkeyID(w http.ResponseWriter, r *http.Request) (int64, bool) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		writeError(w, http.StatusNotFound, codeNotFound)
		return 0, false
	}
	return id, true
}

// selfWrite runs fn in an audited write transaction for a SelfHandler.
// Inside that transaction it first checks again what SignedIn checked
// before the handler ran: the session r presents is still by's
// (session.ErrNoSession otherwise). Without it, a request that was already
// past the guard would still commit its change after the session ended. For
// a new passkey that matters most: one added from a stolen session a moment
// after the owner re-enrolled would survive the re-enrollment, which must
// leave only the passkey it registers (PRD §5.2, §5.3). A refused change
// stores and audits nothing.
func (a *API) selfWrite(r *http.Request, by audit.Actor, fn func(tx *audit.Tx) error) error {
	ctx := r.Context()
	return a.log.Write(ctx, a.store, func(tx *audit.Tx) error {
		if err := session.Held(ctx, tx.Tx, by.ID, presentedSession(r)); err != nil {
			return err
		}
		return fn(tx)
	})
}

// selfChange runs fn as by's own change (selfWrite) and answers 204, or
// the mapped error.
func (a *API) selfChange(w http.ResponseWriter, r *http.Request, by audit.Actor, fn func(tx *audit.Tx) error) {
	if err := a.selfWrite(r, by, fn); err != nil {
		a.selfError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// selfError maps an error from My passkeys to a response. Anything
// unexpected is a logged 500.
func (a *API) selfError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, authn.ErrCeremonyDropped): // see noCeremony
		writeError(w, http.StatusBadRequest, codeBusy)
	case errors.Is(err, authn.ErrNoCeremony):
		writeError(w, http.StatusBadRequest, codeStartAgain)
	case errors.Is(err, authn.ErrCeremonyFailed):
		// The user is signed in, but nothing was stored or changed, so
		// nothing is audited (PRD §5.8 lists passkeys added).
		a.logger.Info("new passkey rejected", "err", err)
		writeError(w, http.StatusBadRequest, codeRegistrationRejected)
	case errors.Is(err, authn.ErrPasskeyRegistered):
		writeError(w, http.StatusConflict, codePasskeyExists)
	case errors.Is(err, authn.ErrTooManyPasskeys):
		writeError(w, http.StatusConflict, codeTooManyPasskeys)
	case errors.Is(err, authn.ErrLastPasskey):
		writeError(w, http.StatusConflict, codeLastPasskey)
	case errors.Is(err, authn.ErrInvalidPasskeyName):
		writeError(w, http.StatusBadRequest, codeInvalidPasskeyName)
	case errors.Is(err, rbac.ErrNotFound):
		writeError(w, http.StatusNotFound, codeNotFound)
	case errors.Is(err, authn.ErrUserNotActive), errors.Is(err, session.ErrNoSession):
		// Disabled or signed out since the session check.
		writeError(w, http.StatusUnauthorized, codeSignIn)
	default:
		a.internalError(w, r, err)
	}
}
