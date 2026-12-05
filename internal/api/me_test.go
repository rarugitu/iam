package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/session"
)

func (b *browser) me() *httptest.ResponseRecorder {
	b.e.t.Helper()
	return b.send(b.e.api.Me, http.MethodGet, "/api/me", nil)
}

func (b *browser) meOK() meResponse {
	b.e.t.Helper()
	w := b.me()
	if w.Code != http.StatusOK {
		b.e.t.Fatalf("GET /api/me: %d %s", w.Code, w.Body)
	}
	return decode[meResponse](b.e.t, w)
}

// NAV §5.3: the signed-in user's name, admin flag and session end.
func TestMe(t *testing.T) {
	e := newTestEnv(t)
	signedInAt := e.clock
	_, _, rootB := e.enrolledAdmin("root")
	alice, _, aliceB := e.enrolled("alice")
	end := signedInAt.Add(session.AbsoluteTimeout).Unix()

	if got := rootB.meOK(); got != (meResponse{Username: "root", Admin: true, SessionEndsAt: end}) {
		t.Errorf("admin: %+v", got)
	}
	if got := aliceB.meOK(); got != (meResponse{Username: "alice", Admin: false, SessionEndsAt: end}) {
		t.Errorf("user: %+v", got)
	}

	// Admin means admin on iam, read on every request.
	e.grant(alice, rbac.IAMClient, rbac.AdminRole)
	if !aliceB.meOK().Admin {
		t.Error("granted admin: admin false")
	}
	e.write(func(ctx context.Context, tx *audit.Tx) error {
		return rbac.RevokeRole(ctx, tx, cli, alice, rbac.IAMClient, rbac.AdminRole)
	})
	if aliceB.meOK().Admin {
		t.Error("revoked admin: admin true")
	}

	// The end is absolute: activity doesn't move it, and it keeps the
	// session alive past the idle timeout until that end.
	before := e.count(`SELECT count(*) FROM audit_log`)
	for range 23 { // 23 × 7 h = 161 h
		e.clock = e.clock.Add(7 * time.Hour)
		if got := aliceB.meOK().SessionEndsAt; got != end {
			t.Fatalf("at %s: session_ends_at %d, want %d", e.clock.Sub(signedInAt), got, end)
		}
	}
	if n := e.count(`SELECT count(*) FROM audit_log`); n != before {
		t.Errorf("reading /api/me added %d audit entries", n-before)
	}
	e.clock = e.clock.Add(7 * time.Hour) // 168 h: the absolute end
	if e.clock.Unix() != end {
		t.Fatalf("clock %d, want the end %d", e.clock.Unix(), end)
	}
	wantStatus(t, aliceB.me(), http.StatusUnauthorized, codeSignIn)
	if _, ok := aliceB.cookies[session.CookieName]; ok {
		t.Error("expired session cookie not cleared")
	}
}

// NAV §5.3, §6: without a live session /api/me answers 401 and tells
// nothing.
func TestMeNeedsLiveSession(t *testing.T) {
	for _, tc := range []struct {
		name string
		kill func(e *testEnv, sub string, b, root *browser)
	}{
		{"no cookie", func(e *testEnv, sub string, b, root *browser) { delete(b.cookies, session.CookieName) }},
		{"unknown session", func(e *testEnv, sub string, b, root *browser) {
			b.cookies[session.CookieName] = &http.Cookie{Name: session.CookieName, Value: "bm9wZQ"}
		}},
		{"idle", func(e *testEnv, sub string, b, root *browser) { e.clock = e.clock.Add(session.IdleTimeout) }},
		{"ended by an admin", func(e *testEnv, sub string, b, root *browser) {
			if w := root.admin(e.api.EndSessions, "DELETE", "/api/admin/users/x/sessions", nil, "sub", sub); w.Code != http.StatusNoContent {
				e.t.Fatalf("end sessions: %d %s", w.Code, w.Body)
			}
		}},
		{"signed out", func(e *testEnv, sub string, b, root *browser) {
			if w := b.post(e.api.Logout, "/api/logout", map[string]string{}); w.Code != http.StatusOK {
				e.t.Fatalf("logout: %d %s", w.Code, w.Body)
			}
		}},
		{"disabled user", func(e *testEnv, sub string, b, root *browser) {
			if w := root.admin(e.api.DisableUser, "POST", "/api/admin/users/x/disable", nil, "sub", sub); w.Code != http.StatusNoContent {
				e.t.Fatalf("disable: %d %s", w.Code, w.Body)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			_, _, root := e.enrolledAdmin("root")
			sub, _, b := e.enrolled("alice")
			b.meOK()
			tc.kill(e, sub, b, root)
			w := b.me()
			wantStatus(t, w, http.StatusUnauthorized, codeSignIn)
			if body := w.Body.String(); strings.Contains(body, "alice") || strings.Contains(body, "session_ends_at") {
				t.Errorf("401 body tells something: %s", body)
			}
		})
	}
}

// NAV §6: an admin whose role is revoked while their admin page is still
// open can't do anything admin on the next request: writes are refused,
// change nothing and add no audit entry, and reads are refused too.
func TestAdminRevokedWhilePageOpen(t *testing.T) {
	e := newTestEnv(t)
	root, _, rootB := e.enrolledAdmin("root")
	second, _, secondB := e.enrolledAdmin("second")
	alice, _, _ := e.enrolled("alice")
	if w := secondB.admin(e.api.ListUsers, "GET", "/api/admin/users", nil); w.Code != http.StatusOK {
		t.Fatalf("before the revoke: %d", w.Code)
	}
	if w := rootB.admin(e.api.RevokeRole, "DELETE", "/api/admin/users/x/roles/iam/admin", nil,
		"sub", second, "client", rbac.IAMClient, "role", rbac.AdminRole); w.Code != http.StatusNoContent {
		t.Fatalf("revoke: %d %s", w.Code, w.Body)
	}
	before := e.count(`SELECT count(*) FROM audit_log`)

	for name, req := range map[string]struct {
		h      AdminHandler
		method string
		body   any
		path   []string
	}{
		"create user":   {e.api.CreateUser, "POST", map[string]string{"username": "evil"}, nil},
		"disable":       {e.api.DisableUser, "POST", nil, []string{"sub", root}},
		"delete":        {e.api.DeleteUser, "DELETE", nil, []string{"sub", alice}},
		"link":          {e.api.IssueLink, "POST", nil, []string{"sub", alice}},
		"end sessions":  {e.api.EndSessions, "DELETE", nil, []string{"sub", root}},
		"grant back":    {e.api.GrantRole, "PUT", nil, []string{"sub", second, "client", rbac.IAMClient, "role", rbac.AdminRole}},
		"create client": {e.api.CreateClient, "POST", map[string]string{"client_id": "evil"}, nil},
		"list users":    {e.api.ListUsers, "GET", nil, nil},
		"get user":      {e.api.GetUser, "GET", nil, []string{"sub", root}},
		"list clients":  {e.api.ListClients, "GET", nil, nil},
		"audit":         {e.api.ListAudit, "GET", nil, nil},
	} {
		w := secondB.admin(req.h, req.method, "/api/admin/x", req.body, req.path...)
		if w.Code != http.StatusForbidden || errorMessage(t, w) != codeNotAdmin {
			t.Errorf("%s: %d %s, want 403 %q", name, w.Code, w.Body, codeNotAdmin)
		}
	}
	if n := e.count(`SELECT count(*) FROM audit_log`); n != before {
		t.Errorf("refused requests added %d audit entries", n-before)
	}
	if e.status(root) != rbac.StatusActive || e.status(alice) != rbac.StatusActive ||
		e.count(`SELECT count(*) FROM users`) != 3 || e.count(`SELECT count(*) FROM clients WHERE client_id = 'evil'`) != 0 ||
		e.count(`SELECT count(*) FROM invites`) != 0 || !rootB.signedIn(root) {
		t.Error("a refused request changed state")
	}
	if secondB.meOK().Admin {
		t.Error("/api/me still says admin")
	}
}
