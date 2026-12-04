package oidc

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rarugitu/iam/internal/session"
)

// breakKeys makes every read of the signing keys fail while sessions,
// clients and redirect URIs still work: the store error verifyIDToken
// sees on a bad day.
func (e *authEnv) breakKeys() {
	e.t.Helper()
	e.exec(`ALTER TABLE signing_keys RENAME TO signing_keys_gone`)
}

// send runs h on a GET (query) or POST (form) request to path carrying p
// and sub's session cookie, without checkBare: a 500 is the expected answer.
func (e *authEnv) send(h http.HandlerFunc, method, path string, p url.Values, sub string) *httptest.ResponseRecorder {
	e.t.Helper()
	var r *http.Request
	if method == http.MethodPost {
		r = httptest.NewRequest(method, path, strings.NewReader(p.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		r = httptest.NewRequest(method, path+"?"+p.Encode(), nil)
	}
	r.AddCookie(&http.Cookie{Name: session.CookieName, Value: e.sessions[sub]})
	w := httptest.NewRecorder()
	h(w, r)
	return w
}

// PRD §5.4, OIDC Core §3.1.2.1 (M2.R5): only a hint iam didn't sign counts
// as missing. When the keys can't be read, /authorize must not drop the
// hint and give alice's code to an app asking about bob: it answers 500,
// issues no code and parks nothing.
func TestAuthorizeHintStoreError(t *testing.T) {
	for _, method := range methods {
		for _, prompt := range []string{"none", ""} {
			t.Run(method+" prompt="+prompt, func(t *testing.T) {
				e := newAuthEnv(t)
				e.signIn(aliceSub)
				hintBob := e.signIDToken(bobSub, nil, "", issuer, "JWT", e.now.Add(10*time.Minute))
				e.breakKeys()
				p := params()
				p.Set("id_token_hint", hintBob)
				if prompt != "" {
					p.Set("prompt", prompt)
				}
				w := e.send(e.op.Authorize, method, "/authorize", p, aliceSub)
				if w.Code != http.StatusInternalServerError {
					t.Fatalf("status = %d (Location %q), want 500", w.Code, w.Header().Get("Location"))
				}
				if loc := w.Header().Get("Location"); loc != "" {
					t.Errorf("Location = %q, want none", loc)
				}
				if n := e.count(`SELECT count(*) FROM auth_codes`); n != 0 {
					t.Errorf("%d codes issued", n)
				}
				if e.op.pending.len() != 0 {
					t.Errorf("request parked")
				}
				if got := w.Header().Get("Cache-Control"); got != "no-store" {
					t.Errorf("Cache-Control = %q, want no-store", got)
				}
			})
		}
	}
	// Without a hint the keys aren't read, so the broken table changes
	// nothing: the 500 above comes from checking the hint.
	e := newAuthEnv(t)
	e.signIn(aliceSub)
	e.breakKeys()
	q := appResponse(t, e.authorize(http.MethodGet, params(), aliceSub), appCB)
	if !q.Has("code") {
		t.Errorf("no hint: response = %v, want a code", q)
	}
}

// PRD §5.3 (M2.R5): /logout too treats only a hint iam didn't sign as
// missing. A store error while checking it is a 500 that ends no session.
func TestLogoutHintStoreError(t *testing.T) {
	for _, method := range methods {
		t.Run(method, func(t *testing.T) {
			e := newLogoutEnv(t)
			e.signIn(aliceSub)
			p := e.logoutParams(aliceSub)
			e.breakKeys()
			w := e.send(e.op.Logout, method, "/logout", p, aliceSub)
			if w.Code != http.StatusInternalServerError {
				t.Fatalf("status = %d (Location %q), want 500", w.Code, w.Header().Get("Location"))
			}
			if !e.signedIn(aliceSub) {
				t.Error("session ended")
			}
		})
	}
}
