package api

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/authn"
	"github.com/rarugitu/iam/internal/session"
)

// Messages the enrollment page shows. Every link problem gets one message,
// so the page can't be used to tell an expired link from an unknown one.
const (
	msgInvalidLink   = "This link is invalid or has expired. Ask an administrator for a new one."
	msgStartAgain    = "The passkey request expired. Please try again."
	msgRejected      = "The passkey could not be registered. Please try again."
	msgPasskeyExists = "This passkey is already registered."
)

// enrollBeginRequest carries the link token. The page reads it from the
// URL fragment (/enroll#<token>) and sends it in the body, so it never
// appears in a URL that reaches the server or a proxy log (PRD §5.2).
type enrollBeginRequest struct {
	Token string `json:"token"`
}

type enrollBeginResponse struct {
	Username string `json:"username"`
	Kind     string `json:"kind"` // "enroll" or "reenroll"
	// Options is the argument for navigator.credentials.create
	// ({"publicKey": {...}}, binary fields base64url).
	Options *protocol.CredentialCreation `json:"options"`
}

type enrollFinishRequest struct {
	Token string `json:"token"`
	// Credential is the PublicKeyCredential from navigator.credentials.create
	// as JSON (toJSON(), binary fields base64url).
	Credential json.RawMessage `json:"credential"`
}

// EnrollBegin handles POST /api/enroll/begin (PRD §5.2): it checks the
// link without consuming it, starts a registration ceremony for the link's
// user and returns the username to show and the options for
// navigator.credentials.create. excludeCredentials is empty: an enrollment
// has no passkeys yet and a re-enrollment replaces them all.
//
// 404 for an unusable link.
func (a *API) EnrollBegin(w http.ResponseWriter, r *http.Request) {
	var req enrollBeginRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	l, err := a.lookupLink(r.Context(), req.Token)
	if errors.Is(err, authn.ErrInvalidLink) {
		writeError(w, http.StatusNotFound, msgInvalidLink)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	opts, err := a.ceremonies.BeginRegistration(w, r, &authn.User{Sub: l.UserSub, Username: l.Username})
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, enrollBeginResponse{Username: l.Username, Kind: l.Kind, Options: opts})
}

// EnrollFinish handles POST /api/enroll/finish (PRD §5.2): it verifies the
// new passkey against the ceremony bound to this browser, then in one
// transaction consumes the link, stores the passkey (a re-enroll link
// first deletes the user's passkeys and sessions), audits the enrollment
// and signs the user in with a new session. A session the browser
// presented is ended, whoever's it was: every sign-in gets a new ID (PRD
// §5.3). That is audited as session.ended reason=signin with the enrolled
// user as actor: their sign-in replaced it. Answers 204 with the session
// cookie.
//
// 404 for an unusable link, 400 when the ceremony is missing or expired or
// the passkey is rejected, 409 for a passkey already registered, also in
// place of the 404 or the missing-ceremony 400 (refuseUnlessStored). On
// every error the link stays usable.
func (a *API) EnrollFinish(w http.ResponseWriter, r *http.Request) {
	var req enrollFinishRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	l, err := a.lookupLink(ctx, req.Token)
	if errors.Is(err, authn.ErrInvalidLink) {
		a.refuseUnlessStored(w, r, req.Credential, http.StatusNotFound, msgInvalidLink)
		return
	}
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	// The ceremony was started for the user the link named then; if it
	// names another user now, the library refuses the user handle.
	cred, err := a.ceremonies.FinishRegistration(w, r, &authn.User{Sub: l.UserSub, Username: l.Username}, req.Credential)
	switch {
	case errors.Is(err, authn.ErrNoCeremony):
		a.refuseUnlessStored(w, r, req.Credential, http.StatusBadRequest, msgStartAgain)
		return
	case errors.Is(err, authn.ErrCeremonyFailed):
		// Not audited: whoever holds the link isn't authenticated yet
		// (PRD §5.8 audits failures with registered passkeys only).
		a.logger.Info("enrollment passkey rejected", "user", l.UserSub, "err", err)
		writeError(w, http.StatusBadRequest, msgRejected)
		return
	case err != nil:
		a.internalError(w, r, err)
		return
	}

	now := a.now()
	var id string
	err = a.log.Write(ctx, a.store, func(tx *audit.Tx) error {
		if _, err := authn.Enroll(ctx, tx, r.RemoteAddr, now, req.Token, l.UserSub, cred); err != nil {
			return err
		}
		if c, err := r.Cookie(session.CookieName); err == nil {
			by := audit.Actor{ID: l.UserSub, ClientIP: r.RemoteAddr}
			if err := session.End(ctx, tx, by, c.Value, "signin"); err != nil && !errors.Is(err, session.ErrNoSession) {
				return err
			}
		}
		var err error
		id, err = session.Create(ctx, tx.Tx, now, l.UserSub)
		return err
	})
	switch {
	case errors.Is(err, authn.ErrInvalidLink):
		writeError(w, http.StatusNotFound, msgInvalidLink)
		return
	case errors.Is(err, authn.ErrPasskeyRegistered):
		writeError(w, http.StatusConflict, msgPasskeyExists)
		return
	case err != nil:
		a.internalError(w, r, err)
		return
	}
	http.SetCookie(w, session.Cookie(id, now))
	w.WriteHeader(http.StatusNoContent)
}

// refuseUnlessStored answers a finish request whose ceremony or link is
// used up with status and msg, unless the passkey it carries is already
// stored: then 409, as for any registered passkey. That is the same request
// sent twice after the first was stored (a lost response the browser or a
// proxy resends), and the page tells the device to drop a passkey refused
// with 400 or 404 (PRD §5.2), which would lock its user out.
func (a *API) refuseUnlessStored(w http.ResponseWriter, r *http.Request, credential json.RawMessage, status int, msg string) {
	var stored bool
	err := a.store.Read(r.Context(), func(tx *sql.Tx) error {
		var err error
		stored, err = authn.CredentialStored(r.Context(), tx, credential)
		return err
	})
	switch {
	case err != nil:
		a.internalError(w, r, err)
	case stored:
		writeError(w, http.StatusConflict, msgPasskeyExists)
	default:
		writeError(w, status, msg)
	}
}

func (a *API) lookupLink(ctx context.Context, token string) (authn.Link, error) {
	var l authn.Link
	err := a.store.Read(ctx, func(tx *sql.Tx) error {
		var err error
		l, err = authn.LookupLink(ctx, tx, a.now(), token)
		return err
	})
	return l, err
}
