package api

import (
	"database/sql"
	"net/http"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/authn"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/session"
)

// The admin users API (PRD §5.1, §5.2, §5.7). Users are named by sub in
// the path ({sub}); passkeys by their row ID ({id}), never by credential
// ID. Every change is audited with the admin as actor, in the transaction
// that makes it (PRD §5.8).

type userJSON struct {
	Sub         string `json:"sub"`
	Username    string `json:"username"`
	Status      string `json:"status"`
	Description string `json:"description"`
}

func toUserJSON(u rbac.User) userJSON {
	return userJSON{Sub: u.Sub, Username: u.Username, Status: u.Status, Description: u.Description}
}

type passkeyJSON struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	CreatedAt int64  `json:"created_at"` // unix seconds
}

func toPasskeyJSON(k authn.Passkey) passkeyJSON {
	return passkeyJSON{ID: k.ID, Name: k.Name, CreatedAt: k.CreatedAt.Unix()}
}

// linkJSON is a freshly issued enrollment or re-enroll link. URL holds the
// bearer token in its fragment (PRD §5.2); it appears in this response
// only and is never logged.
type linkJSON struct {
	URL       string `json:"url"`
	Kind      string `json:"kind"`       // enroll or reenroll
	ExpiresAt int64  `json:"expires_at"` // unix seconds
}

func (a *API) toLinkJSON(l authn.IssuedLink) linkJSON {
	return linkJSON{URL: a.issuer + "/enroll#" + l.Token, Kind: l.Kind, ExpiresAt: l.ExpiresAt.Unix()}
}

// listedUserJSON is a user in the list, marked when they hold admin on iam.
type listedUserJSON struct {
	userJSON
	Admin bool `json:"admin"`
}

// ListUsers handles GET /api/admin/users: every user, by username.
func (a *API) ListUsers(w http.ResponseWriter, r *http.Request, _ audit.Actor) {
	ctx := r.Context()
	var users []rbac.ListedUser
	if err := a.store.Read(ctx, func(tx *sql.Tx) error {
		var err error
		users, err = rbac.ListUsers(ctx, tx)
		return err
	}); err != nil {
		a.adminError(w, r, err)
		return
	}
	resp := struct {
		Users []listedUserJSON `json:"users"`
	}{Users: make([]listedUserJSON, len(users))}
	for i, u := range users {
		resp.Users[i] = listedUserJSON{toUserJSON(u.User), u.Admin}
	}
	writeJSON(w, http.StatusOK, resp)
}

// GetUser handles GET /api/admin/users/{sub}: the user, their passkeys and
// the roles they hold on every client.
func (a *API) GetUser(w http.ResponseWriter, r *http.Request, _ audit.Actor) {
	ctx := r.Context()
	sub := r.PathValue("sub")
	var u rbac.User
	var keys []authn.Passkey
	var roles []rbac.Assignment
	if err := a.store.Read(ctx, func(tx *sql.Tx) error {
		var err error
		if u, err = rbac.GetUser(ctx, tx, sub); err != nil {
			return err
		}
		if keys, err = authn.ListPasskeys(ctx, tx, sub); err != nil {
			return err
		}
		roles, err = rbac.UserRoles(ctx, tx, sub)
		return err
	}); err != nil {
		a.adminError(w, r, err)
		return
	}
	resp := struct {
		User     userJSON         `json:"user"`
		Passkeys []passkeyJSON    `json:"passkeys"`
		Roles    []assignmentJSON `json:"roles"`
	}{User: toUserJSON(u), Passkeys: make([]passkeyJSON, len(keys)), Roles: make([]assignmentJSON, len(roles))}
	for i, k := range keys {
		resp.Passkeys[i] = toPasskeyJSON(k)
	}
	for i, ro := range roles {
		resp.Roles[i] = assignmentJSON{ClientID: ro.ClientID, Role: ro.Role}
	}
	writeJSON(w, http.StatusOK, resp)
}

type createUserRequest struct {
	Username string `json:"username"`
}

// CreateUser handles POST /api/admin/users {username}: it creates an
// invited user and issues their enrollment link in one transaction (PRD
// §5.1, §5.2) and answers 201 {user, link}.
func (a *API) CreateUser(w http.ResponseWriter, r *http.Request, by audit.Actor) {
	var req createUserRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	ctx := r.Context()
	var u rbac.User
	var l authn.IssuedLink
	if err := a.adminWrite(r, by, func(tx *audit.Tx) error {
		var err error
		if u, err = rbac.CreateUser(ctx, tx, by, req.Username); err != nil {
			return err
		}
		l, err = authn.IssueLink(ctx, tx, by, a.now(), u.Sub)
		return err
	}); err != nil {
		a.adminError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		User userJSON `json:"user"`
		Link linkJSON `json:"link"`
	}{toUserJSON(u), a.toLinkJSON(l)})
}

type descriptionRequest struct {
	Description string `json:"description"`
}

// SetDescription handles PUT /api/admin/users/{sub}/description
// {description} (PRD §5.1: free text, admin-editable).
func (a *API) SetDescription(w http.ResponseWriter, r *http.Request, by audit.Actor) {
	var req descriptionRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	a.change(w, r, by, func(tx *audit.Tx) error {
		return rbac.SetDescription(r.Context(), tx, by, r.PathValue("sub"), req.Description)
	})
}

// DisableUser handles POST /api/admin/users/{sub}/disable: ends the user's
// sessions and revokes their unused link (PRD §5.1). 409 for the last
// active admin or a user already disabled.
func (a *API) DisableUser(w http.ResponseWriter, r *http.Request, by audit.Actor) {
	a.change(w, r, by, func(tx *audit.Tx) error {
		return rbac.DisableUser(r.Context(), tx, by, r.PathValue("sub"))
	})
}

// EnableUser handles POST /api/admin/users/{sub}/enable: active again, or
// invited without a passkey (PRD §5.1). 409 unless the user is disabled.
func (a *API) EnableUser(w http.ResponseWriter, r *http.Request, by audit.Actor) {
	a.change(w, r, by, func(tx *audit.Tx) error {
		return rbac.EnableUser(r.Context(), tx, by, r.PathValue("sub"))
	})
}

// DeleteUser handles DELETE /api/admin/users/{sub}: removes the user with
// their passkeys, sessions, link and role assignments (PRD §5.1). 409 for
// the last active admin.
func (a *API) DeleteUser(w http.ResponseWriter, r *http.Request, by audit.Actor) {
	a.change(w, r, by, func(tx *audit.Tx) error {
		return rbac.DeleteUser(r.Context(), tx, by, r.PathValue("sub"))
	})
}

// IssueLink handles POST /api/admin/users/{sub}/link: an enrollment link
// for an invited user (24 h), a re-enroll link for an active one (1 h); it
// revokes the user's earlier unused link (PRD §5.1, §5.2). Answers 201
// {link}; 409 for a disabled user. The request body is ignored.
func (a *API) IssueLink(w http.ResponseWriter, r *http.Request, by audit.Actor) {
	ctx := r.Context()
	var l authn.IssuedLink
	if err := a.adminWrite(r, by, func(tx *audit.Tx) error {
		var err error
		l, err = authn.IssueLink(ctx, tx, by, a.now(), r.PathValue("sub"))
		return err
	}); err != nil {
		a.adminError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		Link linkJSON `json:"link"`
	}{a.toLinkJSON(l)})
}

// RemovePasskey handles DELETE /api/admin/users/{sub}/passkeys/{id} (PRD
// §5.2, §5.7). An active user's last passkey can't go (409): the admin
// issues a re-enroll link instead (§5.1, §5.2). A disabled user's can.
// Every session of the user ends with it, except the admin's own when the
// admin removes one of their own passkeys here.
func (a *API) RemovePasskey(w http.ResponseWriter, r *http.Request, by audit.Actor) {
	id, ok := passkeyID(w, r)
	if !ok {
		return
	}
	a.change(w, r, by, func(tx *audit.Tx) error {
		return authn.RemovePasskey(r.Context(), tx, by, r.PathValue("sub"), id, presentedSession(r))
	})
}

// EndSessions handles DELETE /api/admin/users/{sub}/sessions: ends every
// session of the user (PRD §5.3, §5.7), audited as session.ended
// reason=admin. 404 for an unknown user; a user with no session is fine.
func (a *API) EndSessions(w http.ResponseWriter, r *http.Request, by audit.Actor) {
	ctx := r.Context()
	sub := r.PathValue("sub")
	a.change(w, r, by, func(tx *audit.Tx) error {
		if _, err := rbac.GetUser(ctx, tx.Tx, sub); err != nil {
			return err
		}
		_, err := session.EndAll(ctx, tx, by, sub, "admin")
		return err
	})
}

// change runs fn as admin by's change (adminWrite) and answers 204, or the
// mapped error.
func (a *API) change(w http.ResponseWriter, r *http.Request, by audit.Actor, fn func(tx *audit.Tx) error) {
	if err := a.adminWrite(r, by, fn); err != nil {
		a.adminError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
