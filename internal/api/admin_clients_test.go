package api

import (
	"context"
	"database/sql"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/rbac"
)

type clientsResponse struct {
	Clients []clientJSON `json:"clients"`
}

type userRolesResponse struct {
	Roles []assignmentJSON `json:"roles"`
}

// allowed reports whether /authorize or /logout would accept uri.
func (e *testEnv) allowed(client, kind, uri string) bool {
	e.t.Helper()
	var ok bool
	if err := e.store.Read(e.t.Context(), func(tx *sql.Tx) error {
		var err error
		ok, err = rbac.RedirectURIAllowed(e.t.Context(), tx, client, kind, uri)
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
	return ok
}

func wantStatus(t *testing.T, w *httptest.ResponseRecorder, status int, msg string) {
	t.Helper()
	if w.Code != status || (msg != "" && errorMessage(t, w) != msg) {
		t.Errorf("%d %s, want %d %q", w.Code, w.Body, status, msg)
	}
}

func uriPath(kind, uri string) string {
	return "/api/admin/clients/x/" + kind + "?uri=" + url.QueryEscape(uri)
}

func TestAdminClients(t *testing.T) {
	e := newTestEnv(t)
	root, _, b := e.enrolledAdmin("root")
	create := func(body any) *httptest.ResponseRecorder {
		return b.admin(e.api.CreateClient, "POST", "/api/admin/clients", body)
	}
	addURI := func(kind, client, uri string) *httptest.ResponseRecorder {
		return b.admin(e.api.AddURI(kind), "POST", "/api/admin/clients/x/uris", map[string]string{"uri": uri}, "client", client)
	}
	removeURI := func(kind, client, uri string) *httptest.ResponseRecorder {
		return b.admin(e.api.RemoveURI(kind), "DELETE", uriPath("uris", uri), nil, "client", client)
	}

	w := create(map[string]string{"client_id": "app"})
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	if c := decode[struct {
		Client clientJSON `json:"client"`
	}](t, w).Client; c.ClientID != "app" || c.RedirectURIs == nil || c.PostLogoutRedirectURIs == nil || c.Roles == nil {
		t.Errorf("created client = %+v", c)
	}
	if !strings.Contains(w.Body.String(), `"redirect_uris":[]`) {
		t.Errorf("empty lists must be [], not null: %s", w.Body)
	}
	if e.audited(root, "client.created", "app", "") != 1 {
		t.Error("client creation not audited with the admin as actor")
	}
	for _, tc := range []struct {
		name   string
		body   any
		status int
		msg    string
	}{
		{"taken", map[string]string{"client_id": "app"}, http.StatusConflict, codeExists},
		{"iam", map[string]string{"client_id": rbac.IAMClient}, http.StatusConflict, codeExists},
		{"uppercase", map[string]string{"client_id": "App"}, http.StatusBadRequest, codeInvalidClientID},
		{"slash", map[string]string{"client_id": "a/b"}, http.StatusBadRequest, codeInvalidClientID},
		{"empty", map[string]string{"client_id": ""}, http.StatusBadRequest, codeInvalidClientID},
		{"dot segment", map[string]string{"client_id": ".."}, http.StatusBadRequest, codeInvalidClientID},
		{"too long", map[string]string{"client_id": strings.Repeat("a", 65)}, http.StatusBadRequest, codeInvalidClientID},
		{"unknown field", map[string]string{"client_id": "x", "secret": "s"}, http.StatusBadRequest, codeInvalidBody},
	} {
		t.Run("create "+tc.name, func(t *testing.T) { wantStatus(t, create(tc.body), tc.status, tc.msg) })
	}

	const cb, bye = "https://app.example.com/cb", "https://app.example.com/bye"
	wantStatus(t, addURI(rbac.KindLogin, "app", cb), http.StatusNoContent, "")
	wantStatus(t, addURI(rbac.KindLogin, "app", "http://127.0.0.1/cb"), http.StatusNoContent, "")
	wantStatus(t, addURI(rbac.KindPostLogout, "app", bye), http.StatusNoContent, "")
	if e.audited(root, "client.uri_added", "app", "kind=login uri="+cb) != 1 ||
		e.audited(root, "client.uri_added", "app", "kind=post_logout uri="+bye) != 1 {
		t.Error("URI additions not audited")
	}
	// Near misses of a valid URI are refused, not normalized (PRD §5.4).
	for _, uri := range []string{
		"http://app.example.com/cb",         // http off loopback
		"https://App.example.com/cb",        // uppercase host
		"https://app.example.com/cb#frag",   // fragment
		"https://*.example.com/cb",          // wildcard
		"https://user@app.example.com/cb",   // user info
		"https://app.example.com/cb ",       // trailing space
		"https://app.example.com\\@evil/cb", // backslash
		"http://127.0.0.2/cb",               // not a listed loopback host
		"http://localhost.evil.example/cb",  // looks like loopback
		"javascript:alert(1)",
		"/cb",
		"",
	} {
		t.Run("add "+uri, func(t *testing.T) {
			wantStatus(t, addURI(rbac.KindLogin, "app", uri), http.StatusBadRequest, codeInvalidURI)
			wantStatus(t, addURI(rbac.KindPostLogout, "app", uri), http.StatusBadRequest, codeInvalidURI)
		})
	}
	wantStatus(t, addURI(rbac.KindLogin, "app", cb), http.StatusConflict, codeExists)
	wantStatus(t, addURI(rbac.KindLogin, rbac.IAMClient, cb), http.StatusConflict, codeBuiltIn)
	wantStatus(t, addURI(rbac.KindPostLogout, rbac.IAMClient, bye), http.StatusConflict, codeBuiltIn)
	wantStatus(t, addURI(rbac.KindLogin, "nope", cb), http.StatusNotFound, codeNotFound)
	wantStatus(t, b.admin(e.api.AddURI(rbac.KindLogin), "POST", "/api/admin/clients/x/uris",
		map[string]string{"url": cb}, "client", "app"), http.StatusBadRequest, codeInvalidBody)

	w = b.admin(e.api.ListClients, "GET", "/api/admin/clients", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("list: %d %s", w.Code, w.Body)
	}
	list := decode[clientsResponse](t, w).Clients
	if len(list) != 2 || list[0].ClientID != "app" || list[1].ClientID != rbac.IAMClient ||
		!slices.Equal(list[0].RedirectURIs, []string{"http://127.0.0.1/cb", cb}) ||
		!slices.Equal(list[0].PostLogoutRedirectURIs, []string{bye}) ||
		len(list[0].Roles) != 0 || !slices.Equal(list[1].Roles, []string{rbac.AdminRole}) || len(list[1].RedirectURIs) != 0 {
		t.Errorf("list = %+v", list)
	}

	// Removal takes the exact URI and kind: a near miss or the other kind
	// removes nothing.
	for _, tc := range []struct{ kind, uri string }{
		{rbac.KindLogin, cb + "/"}, {rbac.KindLogin, "https://app.example.com/CB"},
		{rbac.KindLogin, "http://127.0.0.1:8080/cb"}, {rbac.KindPostLogout, cb}, {rbac.KindLogin, bye}, {rbac.KindLogin, ""},
	} {
		wantStatus(t, removeURI(tc.kind, "app", tc.uri), http.StatusNotFound, codeNotFound)
	}
	if !e.allowed("app", rbac.KindLogin, cb) || !e.allowed("app", rbac.KindLogin, "http://127.0.0.1:9/cb") ||
		!e.allowed("app", rbac.KindPostLogout, bye) {
		t.Fatal("a near-miss removal removed a URI")
	}
	wantStatus(t, removeURI(rbac.KindLogin, "app", "http://127.0.0.1/cb"), http.StatusNoContent, "")
	wantStatus(t, removeURI(rbac.KindPostLogout, "app", bye), http.StatusNoContent, "")
	if e.allowed("app", rbac.KindLogin, "http://127.0.0.1:9/cb") || e.allowed("app", rbac.KindPostLogout, bye) ||
		!e.allowed("app", rbac.KindLogin, cb) {
		t.Error("removal removed the wrong URIs")
	}
	if e.audited(root, "client.uri_removed", "app", "kind=post_logout uri="+bye) != 1 {
		t.Error("URI removal not audited")
	}
	wantStatus(t, removeURI(rbac.KindPostLogout, "app", bye), http.StatusNotFound, codeNotFound)

	// Delete: iam refuses, an unknown client is 404, app goes with its URIs.
	del := func(client string) *httptest.ResponseRecorder {
		return b.admin(e.api.DeleteClient, "DELETE", "/api/admin/clients/x", nil, "client", client)
	}
	wantStatus(t, del(rbac.IAMClient), http.StatusConflict, codeBuiltIn)
	wantStatus(t, del("nope"), http.StatusNotFound, codeNotFound)
	wantStatus(t, del("app"), http.StatusNoContent, "")
	if e.allowed("app", rbac.KindLogin, cb) || e.audited(root, "client.deleted", "app", "assignments_removed=0") != 1 {
		t.Error("client not deleted or not audited")
	}
	wantStatus(t, del("app"), http.StatusNotFound, codeNotFound)
	if e.count(`SELECT count(*) FROM clients`) != 1 || e.count(`SELECT count(*) FROM roles WHERE client_id = 'iam' AND name = 'admin'`) != 1 {
		t.Error("iam or its admin role is gone")
	}
}

func TestAdminRolesAndAssignments(t *testing.T) {
	e := newTestEnv(t)
	root, _, b := e.enrolledAdmin("root")
	ivy, _, ivyB := e.enrolled("ivy")
	e.write(func(ctx context.Context, tx *audit.Tx) error { return rbac.CreateClient(ctx, tx, cli, "app") })
	role := func(h AdminHandler, method, client, name string, body any) *httptest.ResponseRecorder {
		return b.admin(h, method, "/api/admin/clients/x/roles/y", body, "client", client, "role", name)
	}
	assign := func(h AdminHandler, method, sub, client, name string) *httptest.ResponseRecorder {
		return b.admin(h, method, "/api/admin/users/x/roles/y/z", nil, "sub", sub, "client", client, "role", name)
	}
	rolesOf := func(sub string) []assignmentJSON {
		t.Helper()
		w := b.admin(e.api.GetUser, "GET", "/api/admin/users/x", nil, "sub", sub)
		if w.Code != http.StatusOK {
			t.Fatalf("get user: %d %s", w.Code, w.Body)
		}
		return decode[userRolesResponse](t, w).Roles
	}
	if r := rolesOf(ivy); r == nil || len(r) != 0 {
		t.Errorf("ivy's roles = %#v, want []", r)
	}

	// Create.
	wantStatus(t, role(e.api.CreateRole, "POST", "app", "", map[string]string{"name": "viewer"}), http.StatusNoContent, "")
	wantStatus(t, role(e.api.CreateRole, "POST", "app", "", map[string]string{"name": "editor"}), http.StatusNoContent, "")
	if e.audited(root, "role.created", "app", "role=viewer") != 1 {
		t.Error("role creation not audited")
	}
	for _, tc := range []struct {
		client, name string
		status       int
		msg          string
	}{
		{"app", "viewer", http.StatusConflict, codeExists},
		{"app", "Viewer", http.StatusBadRequest, codeInvalidRoleName},
		{"app", "", http.StatusBadRequest, codeInvalidRoleName},
		{"app", "a b", http.StatusBadRequest, codeInvalidRoleName},
		{"app", ".", http.StatusBadRequest, codeInvalidRoleName},
		{rbac.IAMClient, "auditor", http.StatusConflict, codeBuiltIn},
		{"nope", "viewer", http.StatusNotFound, codeNotFound},
	} {
		wantStatus(t, role(e.api.CreateRole, "POST", tc.client, "", map[string]string{"name": tc.name}), tc.status, tc.msg)
	}

	// Grant: idempotent, audited once; unknown user or role is 404.
	wantStatus(t, assign(e.api.GrantRole, "PUT", ivy, "app", "viewer"), http.StatusNoContent, "")
	wantStatus(t, assign(e.api.GrantRole, "PUT", ivy, "app", "viewer"), http.StatusNoContent, "")
	if e.audited(root, "role.granted", ivy, "client=app role=viewer") != 1 {
		t.Error("grant not audited exactly once")
	}
	wantStatus(t, assign(e.api.GrantRole, "PUT", ivy, "app", "owner"), http.StatusNotFound, codeNotFound)
	wantStatus(t, assign(e.api.GrantRole, "PUT", ivy, "nope", "viewer"), http.StatusNotFound, codeNotFound)
	wantStatus(t, assign(e.api.GrantRole, "PUT", "00000000-0000-7000-8000-000000000000", "app", "viewer"), http.StatusNotFound, codeNotFound)
	if got := rolesOf(ivy); !slices.Equal(got, []assignmentJSON{{"app", "viewer"}}) {
		t.Errorf("ivy's roles = %+v", got)
	}

	// Rename: the assignment follows the role.
	wantStatus(t, role(e.api.RenameRole, "PUT", "app", "viewer", map[string]string{"name": "editor"}), http.StatusConflict, codeExists)
	wantStatus(t, role(e.api.RenameRole, "PUT", "app", "viewer", map[string]string{"name": "Reader"}), http.StatusBadRequest, codeInvalidRoleName)
	wantStatus(t, role(e.api.RenameRole, "PUT", "app", "viewer", map[string]string{"name": ".."}), http.StatusBadRequest, codeInvalidRoleName)
	wantStatus(t, role(e.api.RenameRole, "PUT", "app", "nope", map[string]string{"name": "reader"}), http.StatusNotFound, codeNotFound)
	wantStatus(t, role(e.api.RenameRole, "PUT", "app", "viewer", map[string]string{"name": "reader"}), http.StatusNoContent, "")
	if got := rolesOf(ivy); !slices.Equal(got, []assignmentJSON{{"app", "reader"}}) {
		t.Errorf("after rename, ivy's roles = %+v", got)
	}
	if e.audited(root, "role.renamed", "app", "role=viewer new_name=reader") != 1 {
		t.Error("rename not audited")
	}

	// Revoke.
	wantStatus(t, assign(e.api.RevokeRole, "DELETE", ivy, "app", "editor"), http.StatusNotFound, codeNotFound)
	wantStatus(t, assign(e.api.RevokeRole, "DELETE", ivy, "app", "reader"), http.StatusNoContent, "")
	if len(rolesOf(ivy)) != 0 || e.audited(root, "role.revoked", ivy, "client=app role=reader") != 1 {
		t.Error("revoke not applied or not audited")
	}
	wantStatus(t, assign(e.api.RevokeRole, "DELETE", ivy, "app", "reader"), http.StatusNotFound, codeNotFound)

	// Delete a role with an assignment.
	wantStatus(t, assign(e.api.GrantRole, "PUT", ivy, "app", "editor"), http.StatusNoContent, "")
	wantStatus(t, role(e.api.DeleteRole, "DELETE", "app", "editor", nil), http.StatusNoContent, "")
	if len(rolesOf(ivy)) != 0 || e.audited(root, "role.deleted", "app", "role=editor assignments_removed=1") != 1 {
		t.Error("role delete not applied or not audited")
	}
	wantStatus(t, role(e.api.DeleteRole, "DELETE", "app", "editor", nil), http.StatusNotFound, codeNotFound)

	// The built-in admin role on iam can't be renamed or deleted, but can be
	// granted; the grant gives admin access on the next request.
	wantStatus(t, role(e.api.RenameRole, "PUT", rbac.IAMClient, rbac.AdminRole, map[string]string{"name": "root"}), http.StatusConflict, codeBuiltIn)
	wantStatus(t, role(e.api.DeleteRole, "DELETE", rbac.IAMClient, rbac.AdminRole, nil), http.StatusConflict, codeBuiltIn)
	if e.count(`SELECT count(*) FROM roles WHERE client_id = 'iam' AND name = 'admin'`) != 1 {
		t.Fatal("the admin role changed")
	}
	if w := ivyB.admin(e.api.ListClients, "GET", "/api/admin/clients", nil); w.Code != http.StatusForbidden {
		t.Errorf("non-admin lists clients: %d, want 403", w.Code)
	}
	wantStatus(t, assign(e.api.GrantRole, "PUT", ivy, rbac.IAMClient, rbac.AdminRole), http.StatusNoContent, "")
	if w := ivyB.admin(e.api.ListClients, "GET", "/api/admin/clients", nil); w.Code != http.StatusOK {
		t.Errorf("new admin lists clients: %d, want 200", w.Code)
	}
	if got := rolesOf(ivy); !slices.Equal(got, []assignmentJSON{{rbac.IAMClient, rbac.AdminRole}}) {
		t.Errorf("ivy's roles = %+v", got)
	}
}

// PRD §5.1: the last active admin can't lose admin on iam through the API,
// not even by revoking it themselves.
func TestAdminRevokeLastAdmin(t *testing.T) {
	e := newTestEnv(t)
	root, _, b := e.enrolledAdmin("root")
	revoke := func(b *browser, sub string) *httptest.ResponseRecorder {
		return b.admin(e.api.RevokeRole, "DELETE", "/api/admin/users/x/roles/y/z", nil,
			"sub", sub, "client", rbac.IAMClient, "role", rbac.AdminRole)
	}
	wantStatus(t, revoke(b, root), http.StatusConflict, codeLastAdmin)
	// A second admin who is only invited doesn't count.
	pending, tok := e.invite("pending")
	e.tokens = append(e.tokens, tok)
	e.grant(pending, rbac.IAMClient, rbac.AdminRole)
	wantStatus(t, revoke(b, root), http.StatusConflict, codeLastAdmin)
	if w := b.admin(e.api.ListClients, "GET", "/api/admin/clients", nil); w.Code != http.StatusOK {
		t.Fatalf("root lost admin: %d", w.Code)
	}
	// With another active admin, root may drop it, and is refused at once.
	other, _, otherB := e.enrolledAdmin("other")
	wantStatus(t, revoke(b, root), http.StatusNoContent, "")
	if w := b.admin(e.api.ListClients, "GET", "/api/admin/clients", nil); w.Code != http.StatusForbidden {
		t.Errorf("after revoking own admin: %d, want 403", w.Code)
	}
	if e.audited(root, "role.revoked", root, "client=iam role=admin") != 1 {
		t.Error("revoke not audited")
	}
	// other is now the last active admin.
	wantStatus(t, revoke(otherB, other), http.StatusConflict, codeLastAdmin)
}

// A signed-in non-admin's client and role requests change nothing and add
// no audit entry (PRD §5.6).
func TestAdminClientsNonAdminChangesNothing(t *testing.T) {
	e := newTestEnv(t)
	root, _, _ := e.enrolledAdmin("root")
	mallory, _, b := e.enrolled("mallory")
	e.write(func(ctx context.Context, tx *audit.Tx) error {
		if err := rbac.CreateClient(ctx, tx, cli, "app"); err != nil {
			return err
		}
		if err := rbac.AddRedirectURI(ctx, tx, cli, "app", rbac.KindLogin, "https://app.example.com/cb"); err != nil {
			return err
		}
		return rbac.CreateRole(ctx, tx, cli, "app", "viewer")
	})
	before := e.count(`SELECT count(*) FROM audit_log`)
	snapshot := func() string {
		return e.dumpRows(
			`SELECT client_id FROM clients ORDER BY client_id`,
			`SELECT client_id || '|' || kind || '|' || uri FROM redirect_uris ORDER BY 1`,
			`SELECT id || '|' || client_id || '|' || name FROM roles ORDER BY id`,
			`SELECT user_sub || '|' || role_id FROM user_roles ORDER BY 1`,
			auditHead)
	}
	was := snapshot()
	uriBody := map[string]string{"uri": "https://evil.example/cb"}
	for name, req := range map[string]struct {
		h      AdminHandler
		method string
		path   string
		body   any
	}{
		"list":        {e.api.ListClients, "GET", "/api/admin/clients", nil},
		"create":      {e.api.CreateClient, "POST", "/api/admin/clients", map[string]string{"client_id": "evil"}},
		"delete":      {e.api.DeleteClient, "DELETE", "/api/admin/clients/x", nil},
		"add uri":     {e.api.AddURI(rbac.KindLogin), "POST", "/api/admin/clients/x/redirect_uris", uriBody},
		"add logout":  {e.api.AddURI(rbac.KindPostLogout), "POST", "/api/admin/clients/x/post_logout_redirect_uris", uriBody},
		"remove uri":  {e.api.RemoveURI(rbac.KindLogin), "DELETE", uriPath("redirect_uris", "https://app.example.com/cb"), nil},
		"create role": {e.api.CreateRole, "POST", "/api/admin/clients/x/roles", map[string]string{"name": "evil"}},
		"rename role": {e.api.RenameRole, "PUT", "/api/admin/clients/x/roles/y", map[string]string{"name": "evil"}},
		"delete role": {e.api.DeleteRole, "DELETE", "/api/admin/clients/x/roles/y", nil},
		"grant self":  {e.api.GrantRole, "PUT", "/api/admin/users/x/roles/y/z", nil},
		"revoke root": {e.api.RevokeRole, "DELETE", "/api/admin/users/x/roles/y/z", nil},
	} {
		sub, client, role := mallory, "app", "viewer"
		switch name {
		case "grant self":
			client, role = rbac.IAMClient, rbac.AdminRole
		case "revoke root":
			sub, client, role = root, rbac.IAMClient, rbac.AdminRole
		}
		w := b.admin(req.h, req.method, req.path, req.body, "sub", sub, "client", client, "role", role)
		if w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "app.example.com") {
			t.Errorf("%s: %d %s, want 403", name, w.Code, w.Body)
		}
	}
	if n := e.count(`SELECT count(*) FROM audit_log`); n != before {
		t.Errorf("non-admin requests added %d audit entries", n-before)
	}
	if now := snapshot(); now != was {
		t.Errorf("a non-admin request changed state:\nwas %s\nnow %s", was, now)
	}
}
