package oidc

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/rbac"
)

// PRD §5.4 (RFC 8252 §8.6, RFC 9700 §4.1): iam can't tell which program
// listens on a loopback port, so a loopback redirect URI never gets a code
// from the session alone. With a valid session the request still goes to
// the login page (prompt=none: login_required), on every loopback host;
// the same client's https redirect URIs keep SSO, on loopback hosts too:
// https://localhost:8443/cb is an ordinary https URI (exact match, silent
// SSO), which is why docs/integration.md keeps it to dev clients.
func TestAuthorizeLoopback(t *testing.T) {
	const httpsLoopback = "https://localhost:8443/cb"
	e := newAuthEnv(t)
	by := audit.Actor{ID: audit.ActorCLI}
	err := e.log.Write(t.Context(), e.s, func(tx *audit.Tx) error {
		for _, uri := range []string{"http://[::1]/cb", "http://localhost:8080/cb", httpsLoopback} {
			if err := rbac.AddRedirectURI(t.Context(), tx, by, "app", rbac.KindLogin, uri); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	e.signIn(aliceSub)

	loopbacks := []string{loopbackCB, "http://127.0.0.1:53187/cb", "http://[::1]:4000/cb", "http://localhost:8080/cb", "http://localhost:9/cb"}
	for _, method := range methods {
		for _, uri := range loopbacks {
			t.Run(method+" "+uri, func(t *testing.T) {
				p := params()
				p.Set("redirect_uri", uri)
				codes := e.count(`SELECT count(*) FROM auth_codes`)
				pending := e.op.pending.len()
				e.pendingID(method, p, aliceSub) // fails unless it is the login page
				if e.op.pending.len() != pending+1 {
					t.Error("request not stored")
				}
				if n := e.count(`SELECT count(*) FROM auth_codes`); n != codes {
					t.Errorf("%d codes stored", n-codes)
				}
			})
			t.Run(method+" prompt=none "+uri, func(t *testing.T) {
				p := params()
				p.Set("redirect_uri", uri)
				p.Set("prompt", "none")
				pending := e.op.pending.len()
				q := appResponse(t, e.authorize(method, p, aliceSub), uri)
				if q.Get("error") != "login_required" || q.Get("state") != "st-123" || q.Has("code") {
					t.Errorf("response = %v", q)
				}
				if e.op.pending.len() != pending {
					t.Error("prompt=none stored a pending request")
				}
			})
		}
		// Control: the same session and client, an https redirect URI.
		t.Run(method+" https keeps SSO", func(t *testing.T) {
			p := params()
			p.Set("prompt", "none")
			if q := appResponse(t, e.authorize(method, p, aliceSub), appCB); !q.Has("code") {
				t.Errorf("response = %v", q)
			}
		})
		// https on a loopback host: silent SSO, but no any-port rule.
		t.Run(method+" https loopback host keeps SSO", func(t *testing.T) {
			p := params()
			p.Set("redirect_uri", httpsLoopback)
			p.Set("prompt", "none")
			if q := appResponse(t, e.authorize(method, p, aliceSub), httpsLoopback); !q.Has("code") || q.Has("error") {
				t.Errorf("response = %v", q)
			}
		})
		for _, uri := range []string{"https://localhost:9443/cb", "https://localhost/cb"} {
			t.Run(method+" https loopback host other port "+uri, func(t *testing.T) {
				p := params()
				p.Set("redirect_uri", uri)
				if got := e.authorize(method, p, aliceSub).Header().Get("Location"); got != "/error?reason=redirect_uri" {
					t.Errorf("Location = %q, want the error page", got)
				}
			})
		}
	}
}

// PRD §5.4: the login page names the client and the redirect host of a
// loopback request, and only to the browser the request waits for. Any
// other request gets nothing, and looking leaves the request pending.
func TestLoopbackInfo(t *testing.T) {
	e := newAuthEnv(t)
	loopbackReq := func(uri string) string {
		p := params()
		p.Set("redirect_uri", uri)
		return e.pendingID(http.MethodGet, p, "")
	}
	ask := func(browser, id string) (string, string, bool) {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodGet, "/api/login/request?"+url.Values{"request": {id}}.Encode(), nil)
		if browser != "" {
			r.AddCookie(&http.Cookie{Name: BrowserCookieName, Value: browser})
		}
		return e.op.Loopback(r, id)
	}

	id := loopbackReq("http://127.0.0.1:53187/cb")
	if client, host, ok := ask(e.browser, id); !ok || client != "app" || host != "127.0.0.1:53187" {
		t.Errorf("Loopback = %q, %q, %v", client, host, ok)
	}
	if client, host, ok := ask(e.browser, loopbackReq(loopbackCB)); !ok || client != "app" || host != "127.0.0.1" {
		t.Errorf("no port: Loopback = %q, %q, %v", client, host, ok)
	}

	https := e.pendingID(http.MethodGet, params(), "")
	for name, c := range map[string]struct{ browser, id string }{
		"https request":   {e.browser, https},
		"unknown ID":      {e.browser, strings.Repeat("A", 43)},
		"no cookie":       {"", id},
		"another browser": {newBrowser(t), id},
	} {
		t.Run(name, func(t *testing.T) {
			if client, host, ok := ask(c.browser, c.id); ok || client != "" || host != "" {
				t.Errorf("Loopback = %q, %q, %v", client, host, ok)
			}
		})
	}
	// Still pending: the login page's ceremony finishes it.
	if c := e.resumed(e.resume(id, aliceSub), "http://127.0.0.1:53187/cb"); c.sub != aliceSub {
		t.Errorf("code for %s", c.sub)
	}
}
