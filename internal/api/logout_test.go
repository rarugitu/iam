package api

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/session"
)

const appBye = "https://app.example.com/bye"

// registerLogout registers client app with post-logout URI appBye.
func (e *testEnv) registerLogout() {
	e.t.Helper()
	e.write(func(ctx context.Context, tx *audit.Tx) error {
		if err := rbac.CreateClient(ctx, tx, cli, "app"); err != nil {
			return err
		}
		return rbac.AddRedirectURI(ctx, tx, cli, "app", rbac.KindPostLogout, appBye)
	})
}

func (b *browser) confirmLogout(body any) *httptest.ResponseRecorder {
	b.e.t.Helper()
	return b.post(b.e.api.Logout, "/api/logout", body)
}

// PRD §5.3: "Sign out" on the confirmation page ends this browser's
// session, audited, and returns to the app only through a registered
// post-logout URI.
func TestLogoutConfirm(t *testing.T) {
	long := strings.Repeat("CfDJ8-x%&=", 200) // 2,000 bytes, as some app libraries send (PRD §5.3)
	cases := []struct {
		name string
		body map[string]string
		want string
	}{
		{"to the app", map[string]string{"client_id": "app", "post_logout_redirect_uri": appBye, "state": "s 1"}, appBye + "?state=s+1"},
		{"no state", map[string]string{"client_id": "app", "post_logout_redirect_uri": appBye}, appBye},
		{"long state", map[string]string{"client_id": "app", "post_logout_redirect_uri": appBye, "state": long}, appBye + "?" + url.Values{"state": {long}}.Encode()},
		{"nothing carried", map[string]string{}, "/signed-out"},
		{"unregistered URI", map[string]string{"client_id": "app", "post_logout_redirect_uri": "https://evil.example.com/"}, "/signed-out"},
		{"near-miss URI", map[string]string{"client_id": "app", "post_logout_redirect_uri": appBye + "/"}, "/signed-out"},
		{"login URI", map[string]string{"client_id": "app", "post_logout_redirect_uri": appCB}, "/signed-out"},
		{"other client", map[string]string{"client_id": "iam", "post_logout_redirect_uri": appBye}, "/signed-out"},
		{"no client", map[string]string{"post_logout_redirect_uri": appBye}, "/signed-out"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newTestEnv(t)
			e.registerLogout()
			alice, k, b := e.enrolled("alice")
			other := e.browser()
			if w := other.login(k); w.Code != http.StatusNoContent {
				t.Fatalf("second login: %d", w.Code)
			}
			w := b.confirmLogout(c.body)
			if got := redirectOf(t, w); got != c.want {
				t.Errorf("redirect = %q, want %q", got, c.want)
			}
			if w.Header().Get("Location") != "" {
				t.Error("answered with a redirect; the page follows the JSON")
			}
			if _, ok := b.cookies[session.CookieName]; ok {
				t.Error("session cookie not cleared")
			}
			if e.count(`SELECT count(*) FROM sessions WHERE user_sub = ?`, alice) != 1 || !other.signedIn(alice) {
				t.Error("want exactly the other browser's session left")
			}
			if e.audited(alice, "session.ended", alice, "reason=logout count=1") != 1 {
				t.Error("logout not audited (PRD §5.8)")
			}
		})
	}
}

// Without a live session there is nothing to end, but the page still gets
// where to go (never a 401 that would send it to the login page).
func TestLogoutConfirmWithoutSession(t *testing.T) {
	e := newTestEnv(t)
	e.registerLogout()
	_, _, b := e.enrolled("alice")
	stale := b.cookies[session.CookieName].Value
	body := map[string]string{"client_id": "app", "post_logout_redirect_uri": appBye, "state": "x"}
	if got := redirectOf(t, b.confirmLogout(body)); got != appBye+"?state=x" {
		t.Fatalf("first: %q", got)
	}
	audited := e.count(`SELECT count(*) FROM audit_log`)
	for name, br := range map[string]*browser{"no cookie": b, "ended session": e.browser(), "garbage cookie": e.browser()} {
		switch name {
		case "ended session":
			br.cookies[session.CookieName] = &http.Cookie{Name: session.CookieName, Value: stale}
		case "garbage cookie":
			br.cookies[session.CookieName] = &http.Cookie{Name: session.CookieName, Value: "nope"}
		}
		w := br.confirmLogout(body)
		if got := redirectOf(t, w); got != appBye+"?state=x" {
			t.Errorf("%s: redirect %q", name, got)
		}
		if _, ok := br.cookies[session.CookieName]; ok {
			t.Errorf("%s: cookie kept", name)
		}
	}
	if n := e.count(`SELECT count(*) FROM audit_log`); n != audited {
		t.Errorf("audit grew by %d without a live session", n-audited)
	}
}

// Bodies the API refuses (iam-conventions: DisallowUnknownFields) end
// nothing.
func TestLogoutConfirmBadRequests(t *testing.T) {
	e := newTestEnv(t)
	e.registerLogout()
	alice, _, b := e.enrolled("alice")
	for name, body := range map[string]string{
		"unknown field": `{"client_id":"app","id_token_hint":"x"}`,
		"not an object": `[]`,
		"trailing":      `{} {}`,
	} {
		r := httptest.NewRequest(http.MethodPost, testIssuer+"/api/logout", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		r.AddCookie(b.cookies[session.CookieName])
		w := httptest.NewRecorder()
		e.api.Logout(w, r)
		if w.Code != http.StatusBadRequest {
			t.Errorf("%s: %d, want 400", name, w.Code)
		}
	}
	if !b.signedIn(alice) {
		t.Error("a refused request ended the session")
	}
}
