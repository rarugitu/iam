package api

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/authn"
	"github.com/rarugitu/iam/internal/authn/authntest"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/session"
)

// admin sends a request through the Admin guard to h.
func (b *browser) admin(h AdminHandler, method, path string, body any, pathValues ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	return b.send(b.e.api.Admin(h), method, path, body, pathValues...)
}

// enrolledAdmin creates and enrolls a user holding admin on iam, signed in
// in the returned browser.
func (e *testEnv) enrolledAdmin(name string) (string, *authntest.SoftKey, *browser) {
	e.t.Helper()
	sub, k, b := e.enrolled(name)
	e.grant(sub, rbac.IAMClient, rbac.AdminRole)
	return sub, k, b
}

func (e *testEnv) grant(sub, client, role string) {
	e.t.Helper()
	e.write(func(ctx context.Context, tx *audit.Tx) error {
		return rbac.GrantRole(ctx, tx, cli, sub, client, role)
	})
}

func (e *testEnv) status(sub string) string {
	e.t.Helper()
	var u rbac.User
	e.write(func(ctx context.Context, tx *audit.Tx) error {
		var err error
		u, err = rbac.GetUser(ctx, tx.Tx, sub)
		return err
	})
	return u.Status
}

func decode[T any](t *testing.T, w *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(w.Body.Bytes(), &v); err != nil {
		t.Fatalf("response %q: %v", w.Body, err)
	}
	return v
}

type userResponse struct {
	User     userJSON      `json:"user"`
	Passkeys []passkeyJSON `json:"passkeys"`
	Link     linkJSON      `json:"link"`
}

// linkToken returns the token in a link URL and records it for the
// no-secrets-in-logs check.
func (e *testEnv) linkToken(l linkJSON) string {
	e.t.Helper()
	tok, ok := strings.CutPrefix(l.URL, testIssuer+"/enroll#")
	if !ok || tok == "" {
		e.t.Fatalf("link URL %q is not %s/enroll#<token>", l.URL, testIssuer)
	}
	e.tokens = append(e.tokens, tok)
	return tok
}

// PRD §5.6: admin on iam is checked on every request, so a revoked role,
// a disabled admin or an ended session loses access on the next request.
func TestAdminGuard(t *testing.T) {
	e := newTestEnv(t)
	_, _, rootB := e.enrolledAdmin("root")
	second, _, secondB := e.enrolledAdmin("second")
	_, _, userB := e.enrolled("user")
	list := func(b *browser) int { return b.admin(e.api.ListUsers, "GET", "/api/admin/users", nil).Code }

	if got := list(rootB); got != http.StatusOK {
		t.Fatalf("admin: %d", got)
	}
	if got := list(e.browser()); got != http.StatusUnauthorized {
		t.Errorf("no session: %d, want 401", got)
	}
	if w := userB.admin(e.api.ListUsers, "GET", "/api/admin/users", nil); w.Code != http.StatusForbidden || errorMessage(t, w) != codeNotAdmin {
		t.Errorf("signed-in non-admin: %d %s, want 403", w.Code, w.Body)
	}
	// An admin role on another client is not admin on iam.
	e.write(func(ctx context.Context, tx *audit.Tx) error {
		if err := rbac.CreateClient(ctx, tx, cli, "app"); err != nil {
			return err
		}
		return rbac.CreateRole(ctx, tx, cli, "app", rbac.AdminRole)
	})
	user, _, userB2 := e.enrolled("user2")
	e.grant(user, "app", rbac.AdminRole)
	if got := list(userB2); got != http.StatusForbidden {
		t.Errorf("admin on another client: %d, want 403", got)
	}

	// A dead cookie gets 401 and is cleared.
	stale := e.browser()
	stale.cookies[session.CookieName] = &http.Cookie{Name: session.CookieName, Value: "bm9wZQ"}
	if got := list(stale); got != http.StatusUnauthorized {
		t.Errorf("unknown session: %d, want 401", got)
	}
	if _, ok := stale.cookies[session.CookieName]; ok {
		t.Error("dead session cookie not cleared")
	}

	// Revoking the role takes effect on the very next request.
	e.write(func(ctx context.Context, tx *audit.Tx) error {
		return rbac.RevokeRole(ctx, tx, cli, second, rbac.IAMClient, rbac.AdminRole)
	})
	if got := list(secondB); got != http.StatusForbidden {
		t.Errorf("after role revoked: %d, want 403", got)
	}
	e.grant(second, rbac.IAMClient, rbac.AdminRole)
	if got := list(secondB); got != http.StatusOK {
		t.Errorf("after role granted again: %d, want 200", got)
	}
	// A disabled admin is signed out at once.
	if w := rootB.admin(e.api.DisableUser, "POST", "/api/admin/users/x/disable", nil, "sub", second); w.Code != http.StatusNoContent {
		t.Fatalf("disable second: %d %s", w.Code, w.Body)
	}
	if got := list(secondB); got != http.StatusUnauthorized {
		t.Errorf("disabled admin: %d, want 401", got)
	}
	// Idle expiry applies to admin requests like any other.
	e.clock = e.clock.Add(session.IdleTimeout)
	if got := list(rootB); got != http.StatusUnauthorized {
		t.Errorf("idle session: %d, want 401", got)
	}
}

func TestAdminCreateUser(t *testing.T) {
	e := newTestEnv(t)
	root, _, b := e.enrolledAdmin("root")

	w := b.admin(e.api.CreateUser, "POST", "/api/admin/users", map[string]string{"username": "dave"})
	if w.Code != http.StatusCreated {
		t.Fatalf("create: %d %s", w.Code, w.Body)
	}
	resp := decode[userResponse](t, w)
	if resp.User.Username != "dave" || resp.User.Status != rbac.StatusInvited || len(resp.User.Sub) != 36 {
		t.Errorf("user = %+v", resp.User)
	}
	if resp.Link.Kind != authn.LinkEnroll || resp.Link.ExpiresAt != e.clock.Add(authn.EnrollLinkTTL).Unix() {
		t.Errorf("link = %+v", resp.Link)
	}
	// The link works: the enrollment page shows the username.
	tok := e.linkToken(resp.Link)
	if _, begin := e.browser().begin(tok); begin == nil || begin.Username != "dave" {
		t.Errorf("enroll begin with the issued link: %+v", begin)
	}
	sub := resp.User.Sub
	if e.audited(root, "user.created", sub, "username=dave") != 1 || e.count(
		`SELECT count(*) FROM audit_log WHERE actor = ? AND action = 'link.issued' AND target = ?`, root, sub) != 1 {
		t.Error("creation and link not audited with the admin as actor")
	}

	for _, tc := range []struct {
		name   string
		body   any
		status int
		msg    string
	}{
		{"taken", map[string]string{"username": "dave"}, http.StatusConflict, codeUsernameTaken},
		{"uppercase", map[string]string{"username": "Eve"}, http.StatusBadRequest, codeInvalidUsername},
		{"empty", map[string]string{"username": ""}, http.StatusBadRequest, codeInvalidUsername},
		{"too long", map[string]string{"username": strings.Repeat("a", 65)}, http.StatusBadRequest, codeInvalidUsername},
		{"unknown field", map[string]string{"username": "eve", "status": "active"}, http.StatusBadRequest, codeInvalidBody},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := b.admin(e.api.CreateUser, "POST", "/api/admin/users", tc.body)
			if w.Code != tc.status || errorMessage(t, w) != tc.msg {
				t.Errorf("%d %s, want %d %q", w.Code, w.Body, tc.status, tc.msg)
			}
		})
	}
	if n := e.count(`SELECT count(*) FROM users`); n != 2 {
		t.Errorf("%d users, want 2", n)
	}
	if n := e.count(`SELECT count(*) FROM invites`); n != 1 {
		t.Errorf("%d links, want 1", n)
	}
}

func TestAdminListAndGetUser(t *testing.T) {
	e := newTestEnv(t)
	_, _, b := e.enrolledAdmin("root")
	carol, k, _ := e.enrolled("carol")
	e.invite("bob")

	// "admin" is always sent, false included; only root holds admin on iam.
	w := b.admin(e.api.ListUsers, "GET", "/api/admin/users", nil)
	if n := strings.Count(w.Body.String(), `"admin":`); n != 3 {
		t.Errorf("admin field in %d of 3 users: %s", n, w.Body)
	}
	list := decode[struct {
		Users []listedUserJSON `json:"users"`
	}](t, w)
	var names []string
	for _, u := range list.Users {
		names = append(names, fmt.Sprintf("%s:%s:%t", u.Username, u.Status, u.Admin))
	}
	if got := strings.Join(names, " "); got != "bob:invited:false carol:active:false root:active:true" {
		t.Errorf("users = %s", got)
	}

	w = b.admin(e.api.GetUser, "GET", "/api/admin/users/x", nil, "sub", carol)
	if w.Code != http.StatusOK {
		t.Fatalf("get: %d %s", w.Code, w.Body)
	}
	resp := decode[userResponse](t, w)
	if resp.User.Sub != carol || len(resp.Passkeys) != 1 {
		t.Fatalf("get = %+v", resp)
	}
	p := resp.Passkeys[0]
	if p.ID != e.passkeyID(k.ID) || p.Name != testPasskeyName || p.CreatedAt == 0 {
		t.Errorf("passkey = %+v", p)
	}
	// Credential IDs stay private (see authn.Passkey).
	for _, enc := range []*base64.Encoding{base64.RawURLEncoding, base64.StdEncoding, base64.URLEncoding, base64.RawStdEncoding} {
		if strings.Contains(w.Body.String(), enc.EncodeToString(k.ID)) {
			t.Error("the response contains the credential ID")
		}
	}

	if w := b.admin(e.api.GetUser, "GET", "/api/admin/users/x", nil, "sub", "00000000-0000-7000-8000-000000000000"); w.Code != http.StatusNotFound {
		t.Errorf("unknown user: %d", w.Code)
	}
}

// Every PRD §5.1 transition through the API, and the ones it forbids.
func TestAdminUserLifecycle(t *testing.T) {
	e := newTestEnv(t)
	root, _, b := e.enrolledAdmin("root")
	erin, k, erinB := e.enrolled("erin")
	call := func(h AdminHandler, method string, body any) *httptest.ResponseRecorder {
		t.Helper()
		return b.admin(h, method, "/api/admin/users/x", body, "sub", erin)
	}
	want := func(w *httptest.ResponseRecorder, status int, msg string) {
		t.Helper()
		if w.Code != status || (msg != "" && errorMessage(t, w) != msg) {
			t.Errorf("%d %s, want %d %q", w.Code, w.Body, status, msg)
		}
	}

	want(call(e.api.SetDescription, "PUT", map[string]string{"description": "Erin from ops"}), http.StatusNoContent, "")
	if e.count(`SELECT count(*) FROM users WHERE sub = ? AND description = 'Erin from ops'`, erin) != 1 ||
		e.audited(root, "user.edited", erin, "") != 1 {
		t.Error("description not stored or not audited")
	}
	want(call(e.api.SetDescription, "PUT", map[string]int{"description": 1}), http.StatusBadRequest, "")

	// Active user: a re-enroll link (1 h).
	w := call(e.api.IssueLink, "POST", nil)
	want(w, http.StatusCreated, "")
	l := decode[userResponse](t, w).Link
	if l.Kind != authn.LinkReenroll || l.ExpiresAt != e.clock.Add(authn.ReenrollLinkTTL).Unix() {
		t.Errorf("link for an active user = %+v", l)
	}
	e.linkToken(l)

	// Disable: sessions ended, link revoked, no login.
	want(call(e.api.DisableUser, "POST", nil), http.StatusNoContent, "")
	if e.status(erin) != rbac.StatusDisabled || erinB.signedIn(erin) || e.count(`SELECT count(*) FROM invites`) != 0 {
		t.Error("disable: status, sessions or link not handled")
	}
	if e.audited(root, "user.disabled", erin, "links_revoked=1") != 1 {
		t.Error("disable not audited")
	}
	if w := e.browser().login(k); w.Code != http.StatusForbidden {
		t.Errorf("disabled user login: %d, want 403", w.Code)
	}
	want(call(e.api.DisableUser, "POST", nil), http.StatusConflict, codeWrongStatus)
	want(call(e.api.IssueLink, "POST", nil), http.StatusConflict, codeLinkDisabled)

	// Re-enable: active again (she has a passkey).
	want(call(e.api.EnableUser, "POST", nil), http.StatusNoContent, "")
	if e.status(erin) != rbac.StatusActive {
		t.Error("not active after re-enable")
	}
	want(call(e.api.EnableUser, "POST", nil), http.StatusConflict, codeWrongStatus)

	// Delete: gone, with passkeys and sessions.
	want(call(e.api.DeleteUser, "DELETE", nil), http.StatusNoContent, "")
	if e.count(`SELECT count(*) FROM users WHERE sub = ?`, erin) != 0 || e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, erin) != 0 {
		t.Error("user or passkeys left after delete")
	}
	if e.audited(root, "user.deleted", erin, "username=erin") != 1 {
		t.Error("delete not audited")
	}
	for name, h := range map[string]AdminHandler{
		"get": e.api.GetUser, "description": e.api.SetDescription, "disable": e.api.DisableUser,
		"enable": e.api.EnableUser, "delete": e.api.DeleteUser, "link": e.api.IssueLink, "sessions": e.api.EndSessions,
	} {
		var body any
		if name == "description" {
			body = map[string]string{"description": ""}
		}
		if w := call(h, "POST", body); w.Code != http.StatusNotFound || errorMessage(t, w) != codeNotFound {
			t.Errorf("%s on a deleted user: %d %s, want 404", name, w.Code, w.Body)
		}
	}
}

// Re-enabling a disabled user without passkeys makes them invited, and
// they get an enrollment link (PRD §5.1).
func TestAdminReenableInvited(t *testing.T) {
	e := newTestEnv(t)
	_, _, b := e.enrolledAdmin("root")
	w := b.admin(e.api.CreateUser, "POST", "/api/admin/users", map[string]string{"username": "fay"})
	resp := decode[userResponse](t, w)
	e.linkToken(resp.Link)
	fay := resp.User.Sub
	for _, h := range []AdminHandler{e.api.DisableUser, e.api.EnableUser} {
		if w := b.admin(h, "POST", "/api/admin/users/x", nil, "sub", fay); w.Code != http.StatusNoContent {
			t.Fatalf("%d %s", w.Code, w.Body)
		}
	}
	if e.status(fay) != rbac.StatusInvited {
		t.Errorf("status %q, want invited", e.status(fay))
	}
	w = b.admin(e.api.IssueLink, "POST", "/api/admin/users/x", nil, "sub", fay)
	if l := decode[userResponse](t, w).Link; l.Kind != authn.LinkEnroll {
		t.Errorf("link kind %q, want enroll", l.Kind)
	} else {
		e.linkToken(l)
	}
}

// PRD §5.1: the last active admin can't be disabled or deleted, through the
// API too, including by themselves.
func TestAdminLastAdmin(t *testing.T) {
	e := newTestEnv(t)
	root, _, b := e.enrolledAdmin("root")
	for name, h := range map[string]AdminHandler{"disable": e.api.DisableUser, "delete": e.api.DeleteUser} {
		w := b.admin(h, "POST", "/api/admin/users/x", nil, "sub", root)
		if w.Code != http.StatusConflict || errorMessage(t, w) != codeLastAdmin {
			t.Errorf("%s the last admin: %d %s, want 409", name, w.Code, w.Body)
		}
	}
	if e.status(root) != rbac.StatusActive || !b.signedIn(root) {
		t.Fatal("the last admin was changed")
	}
	// An invited admin doesn't count as a second one.
	invited, tok := e.invite("pending")
	e.tokens = append(e.tokens, tok)
	e.grant(invited, rbac.IAMClient, rbac.AdminRole)
	if w := b.admin(e.api.DeleteUser, "DELETE", "/api/admin/users/x", nil, "sub", root); w.Code != http.StatusConflict {
		t.Errorf("delete with only an invited second admin: %d, want 409", w.Code)
	}
	// With a second active admin, root may disable themselves.
	e.enrolledAdmin("other")
	if w := b.admin(e.api.DisableUser, "POST", "/api/admin/users/x", nil, "sub", root); w.Code != http.StatusNoContent {
		t.Errorf("disable with another admin: %d %s", w.Code, w.Body)
	}
	if b.signedIn(root) {
		t.Error("disabled admin still signed in")
	}
}

func TestAdminRemovePasskey(t *testing.T) {
	e := newTestEnv(t)
	root, _, b := e.enrolledAdmin("root")
	gus, k, gb := e.enrolled("gus")
	id := e.passkeyID(k.ID)
	remove := func(sub, id string) *httptest.ResponseRecorder {
		return b.admin(e.api.RemovePasskey, "DELETE", "/api/admin/users/x/passkeys/y", nil, "sub", sub, "id", id)
	}
	// Another user's passkey ID, or not a number: 404, nothing removed.
	for _, tc := range [][2]string{{root, itoa(id)}, {gus, "abc"}, {gus, "-1"}, {gus, itoa(id + 1000)}} {
		if w := remove(tc[0], tc[1]); w.Code != http.StatusNotFound {
			t.Errorf("remove %v: %d, want 404", tc, w.Code)
		}
	}
	if e.count(`SELECT count(*) FROM passkeys WHERE id = ?`, id) != 1 {
		t.Fatal("passkey removed by a mismatched request")
	}
	// An active user's last passkey stays (PRD §5.1, §5.2): the admin
	// issues a re-enroll link instead.
	before := e.count(`SELECT count(*) FROM audit_log`)
	wantStatus(t, remove(gus, itoa(id)), http.StatusConflict, codeOnlyPasskey)
	if e.count(`SELECT count(*) FROM passkeys WHERE id = ?`, id) != 1 || e.count(`SELECT count(*) FROM audit_log`) != before {
		t.Fatal("the refused removal changed something")
	}

	// With a second passkey, either can go (lost device).
	k2 := authntest.New(t, []byte(gus))
	id2 := gb.addPasskey(k2)
	gb2 := e.browser()
	if w := gb2.login(k2); w.Code != http.StatusNoContent {
		t.Fatalf("gus's second login: %d", w.Code)
	}
	if w := remove(gus, itoa(id)); w.Code != http.StatusNoContent {
		t.Fatalf("remove: %d %s", w.Code, w.Body)
	}
	if e.audited(root, "passkey.removed", gus, "passkey="+itoa(id)) != 1 {
		t.Error("removal not audited")
	}
	// PRD §5.2: every session of gus ended in the same transaction; the
	// admin's own session isn't one of them and stays.
	if gb.signedIn(gus) || gb2.signedIn(gus) {
		t.Error("a session of gus survived the removal")
	}
	if e.audited(root, "session.ended", gus, "reason=passkey_removed count=2") != 1 {
		t.Error("ending gus's sessions not audited")
	}
	if !b.signedIn(root) {
		t.Error("the admin was signed out")
	}
	if w := e.browser().login(k); w.Code != http.StatusBadRequest {
		t.Errorf("login with the removed passkey: %d, want 400", w.Code)
	}
	if w := remove(gus, itoa(id)); w.Code != http.StatusNotFound {
		t.Errorf("remove twice: %d, want 404", w.Code)
	}
	// The remaining one is the last again.
	wantStatus(t, remove(gus, itoa(id2)), http.StatusConflict, codeOnlyPasskey)

	// A disabled user's last passkey can go; re-enabling then makes the
	// user invited (PRD §5.1 lifecycle).
	if w := b.admin(e.api.DisableUser, "POST", "/api/admin/users/x/disable", nil, "sub", gus); w.Code != http.StatusNoContent {
		t.Fatalf("disable: %d %s", w.Code, w.Body)
	}
	if w := remove(gus, itoa(id2)); w.Code != http.StatusNoContent {
		t.Fatalf("disabled user's last passkey: %d %s", w.Code, w.Body)
	}
	if w := b.admin(e.api.EnableUser, "POST", "/api/admin/users/x/enable", nil, "sub", gus); w.Code != http.StatusNoContent {
		t.Fatalf("enable: %d %s", w.Code, w.Body)
	}
	if got := e.status(gus); got != rbac.StatusInvited {
		t.Errorf("status after re-enabling = %q, want invited", got)
	}
}

// PRD §5.2: an admin removing one of their own passkeys on the admin page
// keeps the session making the change and ends their others.
func TestAdminRemoveOwnPasskey(t *testing.T) {
	e := newTestEnv(t)
	root, k1, b := e.enrolledAdmin("root")
	k2 := authntest.New(t, []byte(root))
	b.addPasskey(k2)
	other := e.browser()
	if w := other.login(k2); w.Code != http.StatusNoContent {
		t.Fatalf("second login: %d", w.Code)
	}
	id := itoa(e.passkeyID(k1.ID))
	if w := b.admin(e.api.RemovePasskey, "DELETE", "/api/admin/users/x/passkeys/y", nil, "sub", root, "id", id); w.Code != http.StatusNoContent {
		t.Fatalf("remove: %d %s", w.Code, w.Body)
	}
	if !b.signedIn(root) {
		t.Error("the session making the change ended")
	}
	if other.signedIn(root) {
		t.Error("the admin's other session survived")
	}
	if e.audited(root, "session.ended", root, "reason=passkey_removed count=1") != 1 {
		t.Error("not audited")
	}
}

func TestAdminEndSessions(t *testing.T) {
	e := newTestEnv(t)
	root, _, b := e.enrolledAdmin("root")
	hal, k, b1 := e.enrolled("hal")
	b2 := e.browser()
	if w := b2.login(k); w.Code != http.StatusNoContent {
		t.Fatalf("second login: %d", w.Code)
	}
	end := func(sub string) int {
		return b.admin(e.api.EndSessions, "DELETE", "/api/admin/users/x/sessions", nil, "sub", sub).Code
	}
	if got := end(hal); got != http.StatusNoContent {
		t.Fatalf("end sessions: %d", got)
	}
	if b1.signedIn(hal) || b2.signedIn(hal) {
		t.Error("a session survived")
	}
	if e.audited(root, "session.ended", hal, "reason=admin count=2") != 1 {
		t.Error("not audited")
	}
	if e.status(hal) != rbac.StatusActive {
		t.Error("ending sessions changed the status")
	}
	if got := end(hal); got != http.StatusNoContent {
		t.Errorf("no sessions left: %d, want 204", got)
	}
	if got := end("nobody"); got != http.StatusNotFound {
		t.Errorf("unknown user: %d, want 404", got)
	}
}

// The last admin can't remove their own last passkey either: they would be
// locked out once the session ends (PRD §5.1). The active-user rule
// refuses it.
func TestAdminRemoveLastAdminPasskey(t *testing.T) {
	e := newTestEnv(t)
	root, k, b := e.enrolledAdmin("root")
	w := b.admin(e.api.RemovePasskey, "DELETE", "/api/admin/users/x/passkeys/y", nil, "sub", root, "id", itoa(e.passkeyID(k.ID)))
	if w.Code != http.StatusConflict || errorMessage(t, w) != codeOnlyPasskey {
		t.Errorf("%d %s, want 409", w.Code, w.Body)
	}
	if e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, root) != 1 {
		t.Error("the last admin's passkey was removed")
	}
}

// A signed-in non-admin's admin requests change nothing and add no audit
// entry (PRD §5.6).
func TestAdminNonAdminChangesNothing(t *testing.T) {
	e := newTestEnv(t)
	root, k, _ := e.enrolledAdmin("root")
	_, _, b := e.enrolled("mallory")
	before := e.count(`SELECT count(*) FROM audit_log`)
	id := itoa(e.passkeyID(k.ID))
	for name, req := range map[string]struct {
		h    AdminHandler
		body any
	}{
		"create":      {e.api.CreateUser, map[string]string{"username": "evil"}},
		"description": {e.api.SetDescription, map[string]string{"description": "pwned"}},
		"disable":     {e.api.DisableUser, nil},
		"enable":      {e.api.EnableUser, nil},
		"delete":      {e.api.DeleteUser, nil},
		"link":        {e.api.IssueLink, nil},
		"passkey":     {e.api.RemovePasskey, nil},
		"sessions":    {e.api.EndSessions, nil},
		"get":         {e.api.GetUser, nil},
	} {
		w := b.admin(req.h, "POST", "/api/admin/users/x", req.body, "sub", root, "id", id)
		if w.Code != http.StatusForbidden || strings.Contains(w.Body.String(), "url") {
			t.Errorf("%s: %d %s, want 403", name, w.Code, w.Body)
		}
	}
	if n := e.count(`SELECT count(*) FROM audit_log`); n != before {
		t.Errorf("non-admin requests added %d audit entries", n-before)
	}
	if e.status(root) != rbac.StatusActive || e.count(`SELECT count(*) FROM users`) != 2 ||
		e.count(`SELECT count(*) FROM passkeys`) != 2 || e.count(`SELECT count(*) FROM invites`) != 0 ||
		e.count(`SELECT count(*) FROM users WHERE description <> ''`) != 0 {
		t.Error("a non-admin request changed state")
	}
}
