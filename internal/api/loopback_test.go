package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/rbac"
)

// loginRequest asks for what the login page shows about request id.
func (b *browser) loginRequest(id string) loginRequestResponse {
	b.e.t.Helper()
	w := b.send(b.e.api.LoginRequest, http.MethodGet, "/api/login/request?"+url.Values{"request": {id}}.Encode(), nil)
	if w.Code != http.StatusOK {
		b.e.t.Fatalf("login request: %d %s", w.Code, w.Body)
	}
	var resp loginRequestResponse
	dec := json.NewDecoder(w.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&resp); err != nil {
		b.e.t.Fatal(err)
	}
	return resp
}

// PRD §5.4: a signed-in browser still gets the login page for a loopback
// redirect URI, and the page learns the client_id and the redirect host;
// only that browser does. An https request gets its reason too. Signing in
// there sends the code to the loopback URI.
func TestLoginRequestLoopback(t *testing.T) {
	e := newTestEnv(t)
	e.registerApp()
	e.write(func(ctx context.Context, tx *audit.Tx) error {
		return rbac.AddRedirectURI(ctx, tx, cli, "app", rbac.KindLogin, "http://127.0.0.1/cb")
	})
	_, k, b := e.enrolledTwice("alice")
	const loopback = "http://127.0.0.1:53187/cb"
	id := b.authorize(url.Values{"redirect_uri": {loopback}}) // signed in, yet the login page

	want := loginRequestResponse{ClientID: "app", RedirectHost: "127.0.0.1:53187", Reason: "loopback"}
	if got := b.loginRequest(id); got != want {
		t.Errorf("loopback request: %+v, want %+v", got, want)
	}
	app, err := url.Parse(appCB)
	if err != nil {
		t.Fatal(err)
	}
	signedOut := e.browser()
	httpsID := signedOut.authorize(nil)
	want = loginRequestResponse{ClientID: "app", RedirectHost: app.Host, Reason: "signed_out"}
	if got := signedOut.loginRequest(httpsID); got != want {
		t.Errorf("https request: %+v, want %+v", got, want)
	}
	for name, c := range map[string]struct {
		b  *browser
		id string
	}{
		"unknown ID":             {b, strings.Repeat("A", 43)},
		"no ID":                  {b, ""},
		"another browser":        {e.browser(), id},
		"another browser, https": {b, httpsID},
	} {
		t.Run(name, func(t *testing.T) {
			if got := c.b.loginRequest(c.id); got != (loginRequestResponse{}) {
				t.Errorf("got %+v, want nothing", got)
			}
		})
	}

	loc := redirectOf(t, b.loginFor(k, id))
	rest, ok := strings.CutPrefix(loc, loopback+"?")
	q, _ := url.ParseQuery(rest)
	if !ok || q.Get("code") == "" || q.Get("state") != "st-1" {
		t.Fatalf("redirect = %q, want %s with a code", loc, loopback)
	}
	e.tokens = append(e.tokens, q.Get("code"))
}
