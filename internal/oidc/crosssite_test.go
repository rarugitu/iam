package oidc

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

// crossSitePost sends p as a form POST to /authorize carrying no cookies at
// all, as a browser does for a form submitted from another site: neither
// the session cookie nor BrowserCookieName is SameSite=None.
func (e *authEnv) crossSitePost(p url.Values) *httptest.ResponseRecorder {
	e.t.Helper()
	own := e.browser
	defer func() { e.browser = own }()
	e.browser = ""
	return e.authorizeOnce(http.MethodPost, p, "")
}

// PRD §5.3, §5.4 (M2.R6): a cross-site POST /authorize arrives without the
// SameSite=Lax session cookie. iam must not treat that as "signed out"
// (forcing a new login, or login_required for prompt=none); it repeats the
// request as GET /authorize with exactly the same parameters, issuing
// nothing, parking nothing and setting no cookie. The browser's GET then
// carries the session and gets a code.
func TestAuthorizePostBounce(t *testing.T) {
	cases := []struct {
		name string
		edit func(url.Values)
	}{
		{"plain", func(url.Values) {}},
		{"prompt=none", func(p url.Values) { p.Set("prompt", "none") }},
		{"unknown parameter kept", func(p url.Values) { p.Set("ui_locales", "de fr") }},
		{"long state", func(p url.Values) { p.Set("state", longValue(maxEchoed)) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newAuthEnv(t)
			e.signIn(aliceSub)
			p := params()
			c.edit(p)
			w := e.crossSitePost(p)
			checkBare(t, http.MethodPost, w)
			q := bounced(t, w, p)
			if n := e.count(`SELECT count(*) FROM auth_codes`); n != 0 {
				t.Errorf("the POST issued %d codes", n)
			}
			if n := e.op.pending.len(); n != 0 {
				t.Errorf("the POST parked %d requests", n)
			}
			// The browser follows with a top-level GET, which carries the
			// Lax session cookie: a code at once, without a new login.
			got := appResponse(t, e.authorizeOnce(http.MethodGet, q, aliceSub), appCB)
			if got.Get("state") != p.Get("state") || got.Has("error") {
				t.Fatalf("GET after the bounce: error %q, state %d bytes", got.Get("error"), len(got.Get("state")))
			}
			if row, ok := e.code(got.Get("code")); !ok || row.sub != aliceSub {
				t.Errorf("code row %+v, %v; want a code for alice", row, ok)
			}
		})
	}

	// Repeated values survive the bounce, so the GET refuses alike.
	t.Run("repeated state", func(t *testing.T) {
		e := newAuthEnv(t)
		e.signIn(aliceSub)
		p := params()
		p.Add("state", "again")
		q := bounced(t, e.crossSitePost(p), p)
		got := appResponse(t, e.authorizeOnce(http.MethodGet, q, aliceSub), appCB)
		if got.Get("error") != "invalid_request" || got.Has("code") || got.Has("state") {
			t.Errorf("GET after the bounce: %v, want invalid_request without state", got)
		}
	})

	// Errors that never reach the app: no bounce, the error page directly.
	t.Run("unknown client", func(t *testing.T) {
		e := newAuthEnv(t)
		p := params()
		p.Set("client_id", "nope")
		if got := e.crossSitePost(p).Header().Get("Location"); got != "/error?reason=client" {
			t.Errorf("Location = %q, want the error page", got)
		}
	})
	t.Run("unregistered redirect URI", func(t *testing.T) {
		e := newAuthEnv(t)
		p := params()
		p.Set("redirect_uri", appCB+"x")
		if got := e.crossSitePost(p).Header().Get("Location"); got != "/error?reason=redirect_uri" {
			t.Errorf("Location = %q, want the error page", got)
		}
	})
	// A same-site POST carries the cookie: no bounce, a code at once.
	t.Run("POST with the session cookie", func(t *testing.T) {
		e := newAuthEnv(t)
		e.signIn(aliceSub)
		appResponse(t, e.authorizeOnce(http.MethodPost, params(), aliceSub), appCB)
	})
}

// M2.R3 + M2.R6: a cross-site POST must not replace the browser's
// BrowserCookieName value, so a login another tab left pending still
// resumes in the same browser after the bounce and its GET.
func TestAuthorizePostKeepsOtherTabs(t *testing.T) {
	e := newAuthEnv(t)
	first := e.pendingID(http.MethodGet, params(), "") // tab 1, not signed in
	own := e.browser

	w := e.crossSitePost(params()) // tab 2: an app's form POST
	q := bounced(t, w, params())
	second := e.pendingID(http.MethodGet, q, "") // tab 2's GET carries the cookie
	if e.browser != own {
		t.Fatal("the browser's cookie changed")
	}
	if first == second {
		t.Fatal("same request ID twice")
	}
	for _, id := range []string{first, second} {
		if c := e.resumed(e.resume(id, aliceSub), appCB); c.sub != aliceSub {
			t.Errorf("code for %s", c.sub)
		}
	}
}
