package oidc

import (
	"crypto/rand"
	"crypto/rsa"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/session"
)

// loopbackBye is a registered loopback post-logout URI: unlike login URIs
// it gets no any-port rule (PRD §5.3 "exactly match").
const loopbackBye = "http://127.0.0.1:8080/bye"

// newLogoutEnv is newAuthEnv plus loopbackBye on app.
func newLogoutEnv(t *testing.T) *authEnv {
	t.Helper()
	e := newAuthEnv(t)
	err := e.log.Write(t.Context(), e.s, func(tx *audit.Tx) error {
		return rbac.AddRedirectURI(t.Context(), tx, audit.Actor{ID: audit.ActorCLI}, "app", rbac.KindPostLogout, loopbackBye)
	})
	if err != nil {
		t.Fatal(err)
	}
	return e
}

// logout sends p to /logout with GET (query) or POST (form), with sub's
// session cookie when sub is not "", and checks it is a bare redirect.
func (e *authEnv) logout(method string, p url.Values, sub string) *httptest.ResponseRecorder {
	e.t.Helper()
	var r *http.Request
	if method == http.MethodPost {
		r = httptest.NewRequest(method, "/logout", strings.NewReader(p.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		r = httptest.NewRequest(method, "/logout?"+p.Encode(), nil)
	}
	if sub != "" {
		r.AddCookie(&http.Cookie{Name: session.CookieName, Value: e.sessions[sub]})
	}
	w := httptest.NewRecorder()
	e.op.Logout(w, r)
	checkBare(e.t, method, w)
	return w
}

// hintFor is an unexpired ID token iam signed for sub on client aud.
func (e *authEnv) hintFor(sub, aud string) string {
	e.t.Helper()
	return e.signWith(idTokenClaims{
		Issuer: issuer, Subject: sub, Audience: aud, Expiry: e.now.Add(TokenTTL).Unix(),
		IssuedAt: e.now.Unix(), AuthTime: e.now.Unix(), PreferredUsername: "x", Roles: []string{},
	}, "")
}

// logoutParams is an RP-initiated logout request from app for sub's ID
// token (no hint when sub is "").
func (e *authEnv) logoutParams(sub string) url.Values {
	p := url.Values{"client_id": {"app"}, "post_logout_redirect_uri": {logoutCB}, "state": {"st-9"}}
	if sub != "" {
		p.Set("id_token_hint", e.hintFor(sub, "app"))
	}
	return p
}

// signedIn reports whether sub's test session still exists.
func (e *authEnv) signedIn(sub string) bool {
	e.t.Helper()
	return e.count(`SELECT count(*) FROM sessions WHERE user_sub = ?`, sub) > 0
}

// logoutsAudited counts session.ended reason=logout entries by sub for sub.
func (e *authEnv) logoutsAudited(sub string) int {
	e.t.Helper()
	return e.count(`SELECT count(*) FROM audit_log WHERE action = 'session.ended' AND actor = ?1 AND target = ?1
		AND details = 'reason=logout count=1'`, sub)
}

// cookieCleared reports whether w removes the session cookie.
func cookieCleared(w *httptest.ResponseRecorder) bool {
	for _, c := range w.Result().Cookies() {
		if c.Name == session.CookieName && c.MaxAge < 0 && c.Value == "" {
			return true
		}
	}
	return false
}

// confirmQuery checks that w sends the browser to the confirmation page
// and returns that page's query.
func confirmQuery(t testing.TB, w *httptest.ResponseRecorder) url.Values {
	t.Helper()
	loc := w.Header().Get("Location")
	path, query, _ := strings.Cut(loc, "?")
	if path != ConfirmLogoutPath {
		t.Fatalf("Location = %q, want the confirmation page %s", loc, ConfirmLogoutPath)
	}
	q, err := url.ParseQuery(query)
	if err != nil {
		t.Fatal(err)
	}
	return q
}

// PRD §5.3: a hint for the session's user ends the session at once and
// returns to the registered post-logout URI with state.
func TestLogoutWithHint(t *testing.T) {
	for _, method := range methods {
		t.Run(method, func(t *testing.T) {
			cases := []struct {
				name string
				edit func(e *authEnv, p url.Values)
				want string
			}{
				{"client_id and hint", nil, logoutCB + "?state=st-9"},
				{"client from the hint", func(_ *authEnv, p url.Values) { p.Del("client_id") }, logoutCB + "?state=st-9"},
				{"no state", func(_ *authEnv, p url.Values) { p.Del("state") }, logoutCB},
				{"state is encoded", func(_ *authEnv, p url.Values) { p.Set("state", "a b&c=d") }, logoutCB + "?state=a+b%26c%3Dd"},
				{"expired hint", func(e *authEnv, p url.Values) {
					c := idTokenClaims{Issuer: issuer, Subject: aliceSub, Audience: "app",
						Expiry: e.now.Add(-30 * 24 * time.Hour).Unix(), IssuedAt: e.now.Add(-31 * 24 * time.Hour).Unix()}
					p.Set("id_token_hint", e.signWith(c, ""))
				}, logoutCB + "?state=st-9"},
				{"exact loopback URI", func(_ *authEnv, p url.Values) { p.Set("post_logout_redirect_uri", loopbackBye) },
					loopbackBye + "?state=st-9"},
				{"no redirect URI", func(_ *authEnv, p url.Values) { p.Del("post_logout_redirect_uri") }, SignedOutPath},
			}
			for _, c := range cases {
				t.Run(c.name, func(t *testing.T) {
					e := newLogoutEnv(t)
					e.signIn(aliceSub)
					e.signIn(bobSub)
					p := e.logoutParams(aliceSub)
					if c.edit != nil {
						c.edit(e, p)
					}
					w := e.logout(method, p, aliceSub)
					if got := w.Header().Get("Location"); got != c.want {
						t.Errorf("Location = %q, want %q", got, c.want)
					}
					if e.signedIn(aliceSub) {
						t.Error("alice's session survived the logout")
					}
					if !e.signedIn(bobSub) {
						t.Error("bob's session ended too")
					}
					if !cookieCleared(w) {
						t.Error("session cookie not cleared")
					}
					if n := e.logoutsAudited(aliceSub); n != 1 {
						t.Errorf("%d session.ended reason=logout entries, want 1 (PRD §5.8)", n)
					}
					if strings.Contains(e.logs.String(), p.Get("id_token_hint")) {
						t.Error("the id_token_hint appears in the logs (PRD §6)")
					}
				})
			}
		})
	}
}

// PRD §5.3, §6: without a verified hint for the session's user, /logout
// only asks; the session stays and nothing is audited.
func TestLogoutNeedsConfirmation(t *testing.T) {
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		edit func(e *authEnv, p url.Values)
	}{
		{"no hint", func(_ *authEnv, p url.Values) { p.Del("id_token_hint") }},
		{"hint for another user", func(e *authEnv, p url.Values) { p.Set("id_token_hint", e.hintFor(bobSub, "app")) }},
		{"hint signed by another key", func(e *authEnv, p url.Values) {
			p.Set("id_token_hint", e.signIDToken(aliceSub, otherKey, e.activeKid(), issuer, "", e.now.Add(time.Minute)))
		}},
		{"hint from another issuer", func(e *authEnv, p url.Values) {
			p.Set("id_token_hint", e.signIDToken(aliceSub, nil, "", "https://evil.example.com", "", e.now.Add(time.Minute)))
		}},
		{"access token as hint", func(e *authEnv, p url.Values) {
			p.Set("id_token_hint", e.signWith(e.accessClaims(aliceSub), typAccessToken))
		}},
		{"garbage hint", func(_ *authEnv, p url.Values) { p.Set("id_token_hint", "not.a.jwt") }},
		{"hint sent twice", func(e *authEnv, p url.Values) { p.Add("id_token_hint", p.Get("id_token_hint")) }},
	}
	for _, method := range methods {
		for _, c := range cases {
			t.Run(method+"/"+c.name, func(t *testing.T) {
				e := newLogoutEnv(t)
				e.signIn(aliceSub)
				p := e.logoutParams(aliceSub)
				c.edit(e, p)
				audited := e.count(`SELECT count(*) FROM audit_log`)
				w := e.logout(method, p, aliceSub)
				q := confirmQuery(t, w)
				want := url.Values{"client_id": {"app"}, "post_logout_redirect_uri": {logoutCB}, "state": {"st-9"}}
				if q.Encode() != want.Encode() {
					t.Errorf("confirmation query = %v, want %v", q, want)
				}
				if !e.signedIn(aliceSub) || cookieCleared(w) {
					t.Error("session ended without confirmation")
				}
				if n := e.count(`SELECT count(*) FROM audit_log`); n != audited {
					t.Errorf("audit grew by %d without a logout", n-audited)
				}
			})
		}
	}
}

// PRD §5.3: anything but an exact registered post-logout URI for the
// client named by client_id or the hint (which must agree), with a state
// iam can carry, ends on iam's signed-out page; the session still ends
// when the hint matches, and the confirmation page gets no redirect.
func TestLogoutRedirectRefused(t *testing.T) {
	long := strings.Repeat("s", maxEchoed+1)
	cases := []struct {
		name string
		edit func(e *authEnv, p url.Values)
	}{
		{"unregistered URI", func(_ *authEnv, p url.Values) { p.Set("post_logout_redirect_uri", "https://evil.example.com/bye") }},
		{"trailing slash", func(_ *authEnv, p url.Values) { p.Set("post_logout_redirect_uri", logoutCB+"/") }},
		{"extra query", func(_ *authEnv, p url.Values) { p.Set("post_logout_redirect_uri", logoutCB+"?x=1") }},
		{"http", func(_ *authEnv, p url.Values) {
			p.Set("post_logout_redirect_uri", strings.Replace(logoutCB, "https:", "http:", 1))
		}},
		{"upper-case host", func(_ *authEnv, p url.Values) {
			p.Set("post_logout_redirect_uri", strings.Replace(logoutCB, "app.example.com", "APP.example.com", 1))
		}},
		{"loopback, other port", func(_ *authEnv, p url.Values) { p.Set("post_logout_redirect_uri", "http://127.0.0.1:9/bye") }},
		{"loopback, no port", func(_ *authEnv, p url.Values) { p.Set("post_logout_redirect_uri", "http://127.0.0.1/bye") }},
		{"a login redirect URI", func(_ *authEnv, p url.Values) { p.Set("post_logout_redirect_uri", appCB) }},
		{"URI of another client", func(e *authEnv, p url.Values) {
			p.Set("id_token_hint", e.hintFor(aliceSub, "other"))
			p.Del("client_id")
		}},
		{"client_id disagrees with the hint", func(_ *authEnv, p url.Values) { p.Set("client_id", "other") }},
		{"client_id not among the hint's audiences", func(e *authEnv, p url.Values) {
			p.Set("id_token_hint", e.multiAudHint(aliceSub, "other", "third"))
		}},
		{"client_id iam", func(e *authEnv, p url.Values) { p.Set("client_id", "iam"); p.Del("id_token_hint") }},
		{"unknown client", func(e *authEnv, p url.Values) { p.Set("client_id", "nope"); p.Del("id_token_hint") }},
		{"no client at all", func(_ *authEnv, p url.Values) { p.Del("client_id"); p.Del("id_token_hint") }},
		{"URI sent twice", func(_ *authEnv, p url.Values) { p.Add("post_logout_redirect_uri", logoutCB) }},
		{"client_id sent twice", func(_ *authEnv, p url.Values) { p.Add("client_id", "app"); p.Del("id_token_hint") }},
		{"state sent twice", func(_ *authEnv, p url.Values) { p.Add("state", "x") }},
		{"state too long", func(_ *authEnv, p url.Values) { p.Set("state", long) }},
	}
	for _, method := range methods {
		for _, c := range cases {
			t.Run(method+"/"+c.name, func(t *testing.T) {
				e := newLogoutEnv(t)
				e.signIn(aliceSub)
				p := e.logoutParams(aliceSub)
				c.edit(e, p)
				hinted := p.Get("id_token_hint") != "" && len(p["id_token_hint"]) == 1
				w := e.logout(method, p, aliceSub)
				if hinted {
					if got := w.Header().Get("Location"); got != SignedOutPath {
						t.Errorf("Location = %q, want %s", got, SignedOutPath)
					}
					if e.signedIn(aliceSub) {
						t.Error("session survived a logout with a matching hint")
					}
				} else if q := confirmQuery(t, w); len(q) != 0 {
					t.Errorf("confirmation page carries %v, want nothing", q)
				}
				// Without a session there is nothing to confirm (a POST
				// without a cookie is repeated as this GET).
				w = e.logout(http.MethodGet, p, "")
				if got := w.Header().Get("Location"); got != SignedOutPath {
					t.Errorf("signed out: Location = %q, want %s", got, SignedOutPath)
				}
				for _, s := range []string{logoutCB, "evil", "127.0.0.1"} {
					if strings.Contains(w.Header().Get("Location"), s) {
						t.Errorf("Location %q goes to %s", w.Header().Get("Location"), s)
					}
				}
			})
		}
	}
}

// RP-Initiated Logout §3: without a live session nothing needs confirming;
// the browser goes straight back to a valid redirect, and a dead cookie is
// removed.
func TestLogoutWithoutSession(t *testing.T) {
	for _, method := range methods {
		t.Run(method, func(t *testing.T) {
			e := newLogoutEnv(t)
			w := e.logout(http.MethodGet, e.logoutParams(""), "")
			if got := w.Header().Get("Location"); got != logoutCB+"?state=st-9" {
				t.Errorf("Location = %q", got)
			}
			if len(w.Result().Cookies()) != 0 {
				t.Error("set a cookie on a request without one")
			}

			// Expired, ended and disabled-user sessions count as none.
			e.signIn(aliceSub)
			e.signIn(carolSub)
			e.signIn(bobSub)
			e.exec(`DELETE FROM sessions WHERE user_sub = ?`, bobSub)
			e.now = e.now.Add(session.IdleTimeout)
			for _, sub := range []string{aliceSub, bobSub, carolSub} {
				w := e.logout(method, e.logoutParams(""), sub)
				if got := w.Header().Get("Location"); got != logoutCB+"?state=st-9" {
					t.Errorf("%s: Location = %q", sub, got)
				}
				if !cookieCleared(w) {
					t.Errorf("%s: dead session cookie not cleared", sub)
				}
			}
			if n := e.count(`SELECT count(*) FROM audit_log WHERE action = 'session.ended'`); n != 0 {
				t.Errorf("%d session.ended entries without a live session", n)
			}
		})
	}
}

// A malformed request counts as one without parameters: confirmation with
// no redirect.
func TestLogoutUnreadable(t *testing.T) {
	e := newLogoutEnv(t)
	e.signIn(aliceSub)
	for name, r := range map[string]*http.Request{
		"query": httptest.NewRequest(http.MethodGet, "/logout?id_token_hint=%zz", nil),
		"body":  httptest.NewRequest(http.MethodPost, "/logout", strings.NewReader("id_token_hint=%zz")),
	} {
		t.Run(name, func(t *testing.T) {
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.AddCookie(&http.Cookie{Name: session.CookieName, Value: e.sessions[aliceSub]})
			w := httptest.NewRecorder()
			e.op.Logout(w, r)
			checkBare(t, r.Method, w)
			if q := confirmQuery(t, w); len(q) != 0 {
				t.Errorf("confirmation page carries %v", q)
			}
			if !e.signedIn(aliceSub) {
				t.Error("session ended")
			}
		})
	}
}

// A POST /logout reads only its body: hints in the query are ignored.
func TestLogoutPostIgnoresQuery(t *testing.T) {
	e := newLogoutEnv(t)
	e.signIn(aliceSub)
	r := httptest.NewRequest(http.MethodPost, "/logout?"+e.logoutParams(aliceSub).Encode(), nil)
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.AddCookie(&http.Cookie{Name: session.CookieName, Value: e.sessions[aliceSub]})
	w := httptest.NewRecorder()
	e.op.Logout(w, r)
	checkBare(t, r.Method, w)
	confirmQuery(t, w)
	if !e.signedIn(aliceSub) {
		t.Error("session ended by a query-string hint on POST")
	}
}

// HEAD /logout must not end a session.
func TestLogoutHead(t *testing.T) {
	e := newLogoutEnv(t)
	e.signIn(aliceSub)
	r := httptest.NewRequest(http.MethodHead, "/logout?"+e.logoutParams(aliceSub).Encode(), nil)
	r.AddCookie(&http.Cookie{Name: session.CookieName, Value: e.sessions[aliceSub]})
	w := httptest.NewRecorder()
	e.op.Logout(w, r)
	if w.Code != http.StatusMethodNotAllowed || !e.signedIn(aliceSub) {
		t.Errorf("HEAD: status %d, signed in %v", w.Code, e.signedIn(aliceSub))
	}
}

// PostLogoutRedirect (the confirmation step) applies the same checks to
// what the confirmation page's URL carries.
func TestPostLogoutRedirect(t *testing.T) {
	e := newLogoutEnv(t)
	cases := []struct{ client, uri, state, want string }{
		{"app", logoutCB, "st", logoutCB + "?state=st"},
		{"app", logoutCB, "", logoutCB},
		{"app", loopbackBye, "a&b", loopbackBye + "?state=a%26b"},
		{"app", logoutCB + "/", "st", SignedOutPath},
		{"app", appCB, "st", SignedOutPath},
		{"app", "http://127.0.0.1:1/bye", "st", SignedOutPath},
		{"other", logoutCB, "st", SignedOutPath},
		{"iam", logoutCB, "st", SignedOutPath},
		{"", logoutCB, "st", SignedOutPath},
		{"app", "", "st", SignedOutPath},
		{"App", logoutCB, "st", SignedOutPath},
		{"app", logoutCB, strings.Repeat("s", maxEchoed+1), SignedOutPath},
	}
	for _, c := range cases {
		got, err := e.op.PostLogoutRedirect(t.Context(), c.client, c.uri, c.state)
		if err != nil || got != c.want {
			t.Errorf("PostLogoutRedirect(%q, %q, %q) = %q, %v; want %q", c.client, c.uri, c.state, got, err, c.want)
		}
	}
	e.s.Close()
	if _, err := e.op.PostLogoutRedirect(t.Context(), "app", logoutCB, ""); err == nil {
		t.Error("no error from a closed store")
	}
}

// multiAudHint is an ID token iam signed for sub with several audiences.
func (e *authEnv) multiAudHint(sub string, aud ...string) string {
	e.t.Helper()
	return e.signWith(jwt.Claims{
		Issuer: issuer, Subject: sub, Audience: jwt.Audience(aud),
		Expiry: jwt.NewNumericDate(e.now.Add(TokenTTL)), IssuedAt: jwt.NewNumericDate(e.now),
	}, "")
}

// A hint with several audiences names a client only through client_id,
// which must be one of them (PRD §5.3 "they must agree").
func TestLogoutMultiAudienceHint(t *testing.T) {
	e := newLogoutEnv(t)
	e.signIn(aliceSub)
	p := e.logoutParams("")
	p.Set("id_token_hint", e.multiAudHint(aliceSub, "other", "app"))
	if got := e.logout(http.MethodGet, p, aliceSub).Header().Get("Location"); got != logoutCB+"?state=st-9" {
		t.Errorf("client_id among aud: Location = %q", got)
	}
	e.signIn(aliceSub)
	p.Del("client_id")
	if got := e.logout(http.MethodGet, p, aliceSub).Header().Get("Location"); got != SignedOutPath {
		t.Errorf("no client_id, several aud: Location = %q, want %s", got, SignedOutPath)
	}
	if e.signedIn(aliceSub) {
		t.Error("the hint matched the session's user, yet the session survived")
	}
}

// A cross-site form POST carries no SameSite=Lax session cookie, so a POST
// without one is repeated as a GET with the same logout parameters (and
// nothing else); the browser sends the cookie on that GET, which then ends
// the session for a matching hint.
func TestLogoutPostWithoutCookie(t *testing.T) {
	e := newLogoutEnv(t)
	e.signIn(aliceSub)
	p := e.logoutParams(aliceSub)
	p.Add("state", "again") // repeated values survive, so the GET decides alike
	p.Set("ui_locales", "de")
	w := e.logout(http.MethodPost, p, "")
	loc := w.Header().Get("Location")
	path, query, _ := strings.Cut(loc, "?")
	if path != "/logout" {
		t.Fatalf("Location = %q, want GET /logout", loc)
	}
	q, err := url.ParseQuery(query)
	if err != nil {
		t.Fatal(err)
	}
	p.Del("ui_locales")
	if q.Encode() != p.Encode() {
		t.Errorf("GET query = %v, want %v", q, p)
	}
	if len(w.Result().Cookies()) != 0 || !e.signedIn(aliceSub) {
		t.Error("the POST touched the session")
	}
	// The browser follows with GET and the cookie.
	q.Del("state")
	q.Set("state", "st-9")
	r := httptest.NewRequest(http.MethodGet, loc, nil)
	r.URL.RawQuery = q.Encode()
	r.AddCookie(&http.Cookie{Name: session.CookieName, Value: e.sessions[aliceSub]})
	w = httptest.NewRecorder()
	e.op.Logout(w, r)
	if got := w.Header().Get("Location"); got != logoutCB+"?state=st-9" || e.signedIn(aliceSub) {
		t.Errorf("GET after the bounce: Location %q, signed in %v", got, e.signedIn(aliceSub))
	}

	// Nothing to carry: a plain /logout.
	if got := e.logout(http.MethodPost, url.Values{}, "").Header().Get("Location"); got != "/logout" {
		t.Errorf("empty POST: Location = %q, want /logout", got)
	}
}
