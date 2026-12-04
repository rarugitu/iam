package api

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/authn/authntest"
	"github.com/rarugitu/iam/internal/oidc"
	"github.com/rarugitu/iam/internal/rbac"
)

const appCB = "https://app.example.com/cb"

// registerApp registers client app with redirect URI appCB.
func (e *testEnv) registerApp() {
	e.t.Helper()
	e.write(func(ctx context.Context, tx *audit.Tx) error {
		if err := rbac.CreateClient(ctx, tx, cli, "app"); err != nil {
			return err
		}
		return rbac.AddRedirectURI(ctx, tx, cli, "app", rbac.KindLogin, appCB)
	})
}

// authorize sends an authorization request for app from this browser,
// with extra parameters, and returns the login page's request ID.
func (b *browser) authorize(extra url.Values) string {
	b.e.t.Helper()
	p := url.Values{
		"client_id": {"app"}, "redirect_uri": {appCB}, "response_type": {"code"}, "scope": {"openid"},
		"state": {"st-1"}, "code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"},
		"code_challenge_method": {"S256"},
	}
	for k, v := range extra {
		p[k] = v
	}
	w := b.send(b.e.op.Authorize, http.MethodGet, "/authorize?"+p.Encode(), nil)
	id, ok := strings.CutPrefix(w.Header().Get("Location"), "/login?request=")
	if w.Code != http.StatusFound || !ok {
		b.e.t.Fatalf("authorize: %d %q, want the login page", w.Code, w.Header().Get("Location"))
	}
	return id
}

// loginFor runs a login with k on the login page opened for request id.
func (b *browser) loginFor(k *authntest.SoftKey, id string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	return b.post(b.e.api.LoginFinish, "/api/login/finish", map[string]any{
		"credential": json.RawMessage(k.Get(b.e.t, b.loginBegin(), testIssuer)),
		"request":    id,
	})
}

// redirect returns the redirect a 200 login response carries.
func redirectOf(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	var resp struct {
		Redirect string `json:"redirect"`
	}
	dec := json.NewDecoder(w.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&resp); err != nil {
		t.Fatal(err)
	}
	return resp.Redirect
}

// enrolledTwice is enrolled plus a second passkey (on another device), so
// logins through the login page resume at once, without the
// single-passkey nudge (nudge_test.go).
func (e *testEnv) enrolledTwice(name string) (string, *authntest.SoftKey, *browser) {
	e.t.Helper()
	sub, k, b := e.enrolled(name)
	b.addPasskey(authntest.New(e.t, []byte(sub)))
	return sub, k, b
}

// codeFor checks that loc is appCB with a code, state st-1 and iss, and
// returns the stored code's user and auth_time.
func (e *testEnv) codeFor(loc string) (string, int64) {
	e.t.Helper()
	rest, ok := strings.CutPrefix(loc, appCB+"?")
	q, err := url.ParseQuery(rest)
	if !ok || err != nil || q.Get("state") != "st-1" || q.Get("iss") != testIssuer || len(q["code"]) != 1 {
		e.t.Fatalf("redirect = %q, want %s with code, state and iss", loc, appCB)
	}
	e.tokens = append(e.tokens, q.Get("code"))
	raw, err := base64.RawURLEncoding.DecodeString(q.Get("code"))
	if err != nil {
		e.t.Fatal(err)
	}
	hash := sha256.Sum256(raw)
	var sub string
	var authTime int64
	err = e.store.Read(e.t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(e.t.Context(), `SELECT user_sub, auth_time FROM auth_codes WHERE code_hash = ?`, hash[:]).
			Scan(&sub, &authTime)
	})
	if err != nil {
		e.t.Fatalf("code not stored: %v", err)
	}
	return sub, authTime
}

// PRD §5.3, §5.4, §7: the login page opened by /authorize signs the user in
// and resumes the request in the same call; the new ceremony satisfies
// prompt=login and max_age, so the browser goes straight to the app.
func TestLoginResumesAuthorize(t *testing.T) {
	for _, c := range []struct {
		name     string
		signedIn bool // whether the browser already has alice's session
		extra    url.Values
	}{
		{"no session", false, nil},
		{"prompt=login", true, url.Values{"prompt": {"login"}}},
		{"max_age=0", true, url.Values{"max_age": {"0"}}},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newTestEnv(t)
			e.registerApp()
			alice, k, b := e.enrolledTwice("alice")
			if !c.signedIn {
				b = e.browser()
			}
			e.clock = e.clock.Add(time.Hour)
			id := b.authorize(c.extra)
			e.clock = e.clock.Add(time.Minute) // the user takes a minute
			loginAt := e.clock

			sub, authTime := e.codeFor(redirectOf(t, b.loginFor(k, id)))
			if sub != alice || authTime != loginAt.Unix() {
				t.Errorf("code for %s at %d, want alice at %d (this ceremony)", sub, authTime, loginAt.Unix())
			}
			if !b.signedIn(alice) {
				t.Error("not signed in")
			}
			// Single use: logging in again with the same ID signs in but
			// lands on the error page, with no second code.
			if loc := redirectOf(t, b.loginFor(k, id)); loc != "/error?reason=expired" {
				t.Errorf("second use: %q", loc)
			}
			if n := e.count(`SELECT count(*) FROM auth_codes`); n != 1 {
				t.Errorf("%d codes, want 1", n)
			}
		})
	}
}

// A login that fails leaves the request pending, so the user can try
// again; an unknown or expired ID ends on the error page after signing in.
func TestLoginResumeFailures(t *testing.T) {
	e := newTestEnv(t)
	e.registerApp()
	alice, k, _ := e.enrolledTwice("alice")
	b := e.browser()
	id := b.authorize(nil)

	stranger := authntest.New(t, []byte(alice)) // never registered
	if w := b.loginFor(stranger, id); w.Code != http.StatusBadRequest {
		t.Fatalf("unknown passkey: %d %s", w.Code, w.Body)
	}
	e.write(func(ctx context.Context, tx *audit.Tx) error { return rbac.DisableUser(ctx, tx, cli, alice) })
	if w := b.loginFor(k, id); w.Code != http.StatusForbidden {
		t.Fatalf("disabled user: %d %s", w.Code, w.Body)
	}
	e.write(func(ctx context.Context, tx *audit.Tx) error { return rbac.EnableUser(ctx, tx, cli, alice) })
	if sub, _ := e.codeFor(redirectOf(t, b.loginFor(k, id))); sub != alice {
		t.Errorf("code for %s", sub)
	}

	for name, id := range map[string]string{
		"unknown": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"expired": func() string {
			id := b.authorize(url.Values{"prompt": {"login"}})
			e.clock = e.clock.Add(10 * time.Minute)
			return id
		}(),
	} {
		if loc := redirectOf(t, b.loginFor(k, id)); loc != "/error?reason=expired" || !b.signedIn(alice) {
			t.Errorf("%s ID: %q, signed in %v", name, loc, b.signedIn(alice))
		}
	}
	// Without an ID the login API answers as before.
	if w := b.login(k); w.Code != http.StatusNoContent {
		t.Errorf("plain login: %d %s", w.Code, w.Body)
	}
}

// PRD §5.2, §5.4; RFC 9700 §4.7: a login page URL that leaks to another
// browser is useless there. Signing in with it signs that browser in and
// ends on the expired-request page with no code; the request stays pending,
// and the browser that sent it to /authorize still gets its code.
func TestLoginResumeOtherBrowser(t *testing.T) {
	e := newTestEnv(t)
	e.registerApp()
	alice, kAlice, _ := e.enrolledTwice("alice")
	bob, kBob, attacker := e.enrolledTwice("bob")
	victim := e.browser()
	id := victim.authorize(nil)
	if _, ok := victim.cookies[oidc.BrowserCookieName]; !ok {
		t.Fatal("/authorize set no browser cookie")
	}

	if loc := redirectOf(t, attacker.loginFor(kBob, id)); loc != "/error?reason=expired" {
		t.Errorf("other browser: %q, want the expired-request page", loc)
	}
	if !attacker.signedIn(bob) {
		t.Error("the other browser's own login failed")
	}
	// A browser that has a cookie of its own, from its own request.
	attacker.authorize(url.Values{"prompt": {"login"}})
	if loc := redirectOf(t, attacker.loginFor(kBob, id)); loc != "/error?reason=expired" {
		t.Errorf("other browser with its own request: %q", loc)
	}
	if n := e.count(`SELECT count(*) FROM auth_codes`); n != 0 {
		t.Fatalf("%d codes issued to the other browser", n)
	}

	if sub, _ := e.codeFor(redirectOf(t, victim.loginFor(kAlice, id))); sub != alice {
		t.Errorf("code for %s, want alice", sub)
	}
}
