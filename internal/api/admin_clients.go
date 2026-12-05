package api

import (
	"database/sql"
	"net/http"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/rbac"
)

// The admin clients API (PRD §5.1, §5.4, §5.6, §5.7): clients with their
// login and post-logout redirect URIs, roles per client, and role
// assignments. Clients are named by client_id ({client}), roles by name
// ({role}). The built-in client iam lists like any other, but only its
// admin role can be granted and revoked (409 otherwise). Every change is
// audited with the admin as actor (PRD §5.8).

type clientJSON struct {
	ClientID               string   `json:"client_id"`
	RedirectURIs           []string `json:"redirect_uris"`
	PostLogoutRedirectURIs []string `json:"post_logout_redirect_uris"`
	Roles                  []string `json:"roles"`
}

func toClientJSON(c rbac.Client) clientJSON {
	return clientJSON{ClientID: c.ID, RedirectURIs: c.RedirectURIs,
		PostLogoutRedirectURIs: c.PostLogoutRedirectURIs, Roles: c.Roles}
}

type assignmentJSON struct {
	ClientID string `json:"client_id"`
	Role     string `json:"role"`
}

// ListClients handles GET /api/admin/clients: every client by client_id,
// with its redirect URIs, post-logout redirect URIs and roles.
func (a *API) ListClients(w http.ResponseWriter, r *http.Request, _ audit.Actor) {
	ctx := r.Context()
	var clients []rbac.Client
	if err := a.store.Read(ctx, func(tx *sql.Tx) error {
		var err error
		clients, err = rbac.ListClients(ctx, tx)
		return err
	}); err != nil {
		a.adminError(w, r, err)
		return
	}
	resp := struct {
		Clients []clientJSON `json:"clients"`
	}{Clients: make([]clientJSON, len(clients))}
	for i, c := range clients {
		resp.Clients[i] = toClientJSON(c)
	}
	writeJSON(w, http.StatusOK, resp)
}

type createClientRequest struct {
	ClientID string `json:"client_id"`
}

// CreateClient handles POST /api/admin/clients {client_id}: a public
// client with an admin-chosen, immutable client_id (PRD §5.1, §5.4).
// Answers 201 {client}; 409 if the client_id is taken.
func (a *API) CreateClient(w http.ResponseWriter, r *http.Request, by audit.Actor) {
	var req createClientRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	if err := a.adminWrite(r, by, func(tx *audit.Tx) error {
		return rbac.CreateClient(r.Context(), tx, by, req.ClientID)
	}); err != nil {
		a.adminError(w, r, err)
		return
	}
	writeJSON(w, http.StatusCreated, struct {
		Client clientJSON `json:"client"`
	}{toClientJSON(rbac.Client{ID: req.ClientID, RedirectURIs: []string{},
		PostLogoutRedirectURIs: []string{}, Roles: []string{}})})
}

// DeleteClient handles DELETE /api/admin/clients/{client}: removes the
// client with its redirect URIs, roles and their assignments. 409 for iam.
func (a *API) DeleteClient(w http.ResponseWriter, r *http.Request, by audit.Actor) {
	a.change(w, r, by, func(tx *audit.Tx) error {
		return rbac.DeleteClient(r.Context(), tx, by, r.PathValue("client"))
	})
}

type uriRequest struct {
	URI string `json:"uri"`
}

// AddURI returns the handler for POST /api/admin/clients/{client}/<kind>
// {uri}, kind being rbac.KindLogin (redirect_uris) or rbac.KindPostLogout
// (post_logout_redirect_uris). The URI is stored exactly as sent and
// must pass rbac.ValidRedirectURI (PRD §5.4): 400 otherwise, 409 if it is
// already registered or the client is iam.
func (a *API) AddURI(kind string) AdminHandler {
	return func(w http.ResponseWriter, r *http.Request, by audit.Actor) {
		var req uriRequest
		if !decodeJSON(w, r, &req) {
			return
		}
		a.change(w, r, by, func(tx *audit.Tx) error {
			return rbac.AddRedirectURI(r.Context(), tx, by, r.PathValue("client"), kind, req.URI)
		})
	}
}

// RemoveURI returns the handler for DELETE
// /api/admin/clients/{client}/<kind>?uri=<uri>, which unregisters that
// exact URI (404 if it isn't registered).
func (a *API) RemoveURI(kind string) AdminHandler {
	return func(w http.ResponseWriter, r *http.Request, by audit.Actor) {
		uri := r.URL.Query().Get("uri")
		a.change(w, r, by, func(tx *audit.Tx) error {
			return rbac.RemoveRedirectURI(r.Context(), tx, by, r.PathValue("client"), kind, uri)
		})
	}
}

type roleRequest struct {
	Name string `json:"name"`
}

// CreateRole handles POST /api/admin/clients/{client}/roles {name}: a flat
// role on the client (PRD §5.6). 409 if it exists or the client is iam.
func (a *API) CreateRole(w http.ResponseWriter, r *http.Request, by audit.Actor) {
	var req roleRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	a.change(w, r, by, func(tx *audit.Tx) error {
		return rbac.CreateRole(r.Context(), tx, by, r.PathValue("client"), req.Name)
	})
}

// RenameRole handles PUT /api/admin/clients/{client}/roles/{role} {name}.
// Assignments keep the role; tokens carry the new name from the next one
// (PRD §5.5). 409 for a taken name or a role of iam.
func (a *API) RenameRole(w http.ResponseWriter, r *http.Request, by audit.Actor) {
	var req roleRequest
	if !decodeJSON(w, r, &req) {
		return
	}
	a.change(w, r, by, func(tx *audit.Tx) error {
		return rbac.RenameRole(r.Context(), tx, by, r.PathValue("client"), r.PathValue("role"), req.Name)
	})
}

// DeleteRole handles DELETE /api/admin/clients/{client}/roles/{role}: the
// role and its assignments. 409 for a role of iam.
func (a *API) DeleteRole(w http.ResponseWriter, r *http.Request, by audit.Actor) {
	a.change(w, r, by, func(tx *audit.Tx) error {
		return rbac.DeleteRole(r.Context(), tx, by, r.PathValue("client"), r.PathValue("role"))
	})
}

// GrantRole handles PUT /api/admin/users/{sub}/roles/{client}/{role}:
// assigns the role (PRD §5.1, §5.6). Granting a held role changes nothing.
// The request body is ignored.
func (a *API) GrantRole(w http.ResponseWriter, r *http.Request, by audit.Actor) {
	a.change(w, r, by, func(tx *audit.Tx) error {
		return rbac.GrantRole(r.Context(), tx, by, r.PathValue("sub"), r.PathValue("client"), r.PathValue("role"))
	})
}

// RevokeRole handles DELETE /api/admin/users/{sub}/roles/{client}/{role}.
// 404 if the user doesn't hold it; 409 for the last active admin losing
// admin on iam (PRD §5.1).
func (a *API) RevokeRole(w http.ResponseWriter, r *http.Request, by audit.Actor) {
	a.change(w, r, by, func(tx *audit.Tx) error {
		return rbac.RevokeRole(r.Context(), tx, by, r.PathValue("sub"), r.PathValue("client"), r.PathValue("role"))
	})
}
