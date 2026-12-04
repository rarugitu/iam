package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rarugitu/iam/internal/authn/authntest"
)

// promptLogin sends a signed-in browser to the login page.
var promptLogin = url.Values{"prompt": {"login"}}

// continueLogin sends the login page's "Continue to app" for request id.
func (b *browser) continueLogin(id string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	return b.self(b.e.api.ContinueLogin, http.MethodPost, "/api/login/continue", map[string]string{"request": id})
}

// nudged checks that a login response is the single-passkey nudge: 200
// {"nudge": true} with no redirect.
func nudged(t *testing.T, w *httptest.ResponseRecorder) {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	var resp map[string]json.RawMessage
	if err := json.NewDecoder(w.Body).Decode(&resp); err != nil {
		t.Fatal(err)
	}
	if len(resp) != 1 || string(resp["nudge"]) != "true" {
		t.Fatalf("login response %v, want only nudge: true", resp)
	}
}

// PRD §5.2, §12: a user with a single passkey who signs in through
// /authorize sees the prompt to add a second one before going back to the
// app. The login holds the request (no code yet); continuing issues the
// code with the login ceremony's auth_time, once. Adding a passkey on the
// way changes nothing about the code.
func TestLoginNudgeHoldsRequest(t *testing.T) {
	for _, c := range []struct {
		name     string
		signedIn bool
		extra    url.Values
		add      bool // add a second passkey before continuing
	}{
		{"no session", false, nil, false},
		{"prompt=login", true, url.Values{"prompt": {"login"}}, false},
		{"adds a passkey", false, nil, true},
	} {
		t.Run(c.name, func(t *testing.T) {
			e := newTestEnv(t)
			e.registerApp()
			alice, k, b := e.enrolled("alice")
			if !c.signedIn {
				b = e.browser()
			}
			e.clock = e.clock.Add(time.Hour)
			id := b.authorize(c.extra)
			e.clock = e.clock.Add(time.Minute)
			loginAt := e.clock

			nudged(t, b.loginFor(k, id))
			if n := e.count(`SELECT count(*) FROM auth_codes`); n != 0 {
				t.Fatalf("%d codes before the user continued", n)
			}
			if !b.signedIn(alice) {
				t.Fatal("not signed in")
			}
			e.clock = e.clock.Add(2 * time.Minute) // reading the prompt
			if c.add {
				b.addPasskey(authntest.New(t, []byte(alice)))
			}
			sub, authTime := e.codeFor(redirectOf(t, b.continueLogin(id)))
			if sub != alice || authTime != loginAt.Unix() {
				t.Errorf("code for %s at %d, want alice at %d (the login ceremony)", sub, authTime, loginAt.Unix())
			}
			if loc := redirectOf(t, b.continueLogin(id)); loc != "/error?reason=expired" {
				t.Errorf("second continue: %q", loc)
			}
			if n := e.count(`SELECT count(*) FROM auth_codes`); n != 1 {
				t.Errorf("%d codes, want 1", n)
			}
		})
	}
}

// Users with two passkeys go straight to the app, so do requests with
// max_age, and prompt=none never shows the nudge: it answers with a bare redirect (PRD §5.4).
func TestLoginNoNudge(t *testing.T) {
	e := newTestEnv(t)
	e.registerApp()
	alice, k, b := e.enrolledTwice("alice")
	if sub, _ := e.codeFor(redirectOf(t, b.loginFor(k, b.authorize(url.Values{"prompt": {"login"}})))); sub != alice {
		t.Errorf("two passkeys: code for %s", sub)
	}

	// A request with max_age goes straight back too: its auth_time must
	// not age while the user reads the prompt.
	carol, kCarol, bc := e.enrolled("carol")
	for _, maxAge := range []string{"0", "3600"} {
		id := bc.authorize(url.Values{"prompt": {"login"}, "max_age": {maxAge}})
		loginAt := e.clock
		if sub, at := e.codeFor(redirectOf(t, bc.loginFor(kCarol, id))); sub != carol || at != loginAt.Unix() {
			t.Errorf("max_age=%s: code for %s at %d", maxAge, sub, at)
		}
	}

	bob, _, bb := e.enrolled("bob") // one passkey, signed in
	p := url.Values{
		"client_id": {"app"}, "redirect_uri": {appCB}, "response_type": {"code"}, "scope": {"openid"},
		"state": {"st-1"}, "code_challenge": {"E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"},
		"code_challenge_method": {"S256"}, "prompt": {"none"},
	}
	w := bb.send(e.op.Authorize, http.MethodGet, "/authorize?"+p.Encode(), nil)
	if w.Code != http.StatusFound || !strings.HasPrefix(w.Header().Get("Location"), appCB+"?") {
		t.Fatalf("prompt=none: %d %q, want a redirect to the app", w.Code, w.Header().Get("Location"))
	}
	if sub, _ := e.codeFor(w.Header().Get("Location")); sub != bob {
		t.Errorf("prompt=none: code for %s", sub)
	}
}

// A one-passkey login on the page of a request that is gone ends on the
// expired-request page, as Resume does, and holds nothing.
func TestLoginNudgeGoneRequest(t *testing.T) {
	e := newTestEnv(t)
	e.registerApp()
	alice, k, b := e.enrolled("alice")
	victim := e.browser()
	for name, id := range map[string]string{
		"unknown":       "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"other browser": victim.authorize(nil),
		"expired": func() string {
			id := b.authorize(promptLogin)
			e.clock = e.clock.Add(10 * time.Minute)
			return id
		}(),
	} {
		if loc := redirectOf(t, b.loginFor(k, id)); loc != "/error?reason=expired" || !b.signedIn(alice) {
			t.Errorf("%s: %q, signed in %v", name, loc, b.signedIn(alice))
		}
		if loc := redirectOf(t, b.continueLogin(id)); loc != "/error?reason=expired" {
			t.Errorf("%s: continue gave %q", name, loc)
		}
	}
	if n := e.count(`SELECT count(*) FROM auth_codes`); n != 0 {
		t.Errorf("%d codes", n)
	}
}

// PRD §5.4: continuing needs the login the nudge was shown for. A session
// alone (prompt=login, max_age=0), another user's session in the same
// browser, the same user's session in another browser, no session, or an
// expired request get no code; the first three leave the request pending
// for the real login.
func TestContinueNeedsHeldLogin(t *testing.T) {
	t.Run("session only", func(t *testing.T) {
		e := newTestEnv(t)
		e.registerApp()
		alice, k, b := e.enrolled("alice")
		for _, extra := range []url.Values{{"prompt": {"login"}}, {"max_age": {"0"}}} {
			id := b.authorize(extra)
			if loc := redirectOf(t, b.continueLogin(id)); loc != "/error?reason=expired" {
				t.Errorf("%v without a login: %q", extra, loc)
			}
			w := b.loginFor(k, id) // still pending
			if extra.Has("prompt") {
				nudged(t, w)
				w = b.continueLogin(id)
			}
			if sub, _ := e.codeFor(redirectOf(t, w)); sub != alice {
				t.Errorf("%v: code for %s", extra, sub)
			}
		}
	})
	t.Run("another user", func(t *testing.T) {
		e := newTestEnv(t)
		e.registerApp()
		alice, kAlice, b := e.enrolled("alice")
		bob, kBob, _ := e.enrolled("bob")
		id := b.authorize(promptLogin)
		nudged(t, b.loginFor(kAlice, id))
		if w := b.login(kBob); w.Code != http.StatusNoContent || !b.signedIn(bob) {
			t.Fatalf("bob's login: %d %s", w.Code, w.Body)
		}
		if loc := redirectOf(t, b.continueLogin(id)); loc != "/error?reason=expired" {
			t.Errorf("bob continues alice's login: %q", loc)
		}
		if n := e.count(`SELECT count(*) FROM auth_codes`); n != 0 {
			t.Fatalf("%d codes", n)
		}
		b.login(kAlice)
		if sub, _ := e.codeFor(redirectOf(t, b.continueLogin(id))); sub != alice {
			t.Errorf("code for %s", sub)
		}
	})
	t.Run("another browser", func(t *testing.T) {
		e := newTestEnv(t)
		e.registerApp()
		alice, k, b := e.enrolled("alice")
		other := e.browser()
		other.login(k)
		id := b.authorize(promptLogin)
		nudged(t, b.loginFor(k, id))
		if loc := redirectOf(t, other.continueLogin(id)); loc != "/error?reason=expired" {
			t.Errorf("other browser: %q", loc)
		}
		other.authorize(promptLogin) // with a browser cookie of its own
		if loc := redirectOf(t, other.continueLogin(id)); loc != "/error?reason=expired" {
			t.Errorf("other browser with its own request: %q", loc)
		}
		if sub, _ := e.codeFor(redirectOf(t, b.continueLogin(id))); sub != alice {
			t.Errorf("code for %s", sub)
		}
	})
	t.Run("no session", func(t *testing.T) {
		e := newTestEnv(t)
		e.registerApp()
		_, k, b := e.enrolled("alice")
		id := b.authorize(promptLogin)
		nudged(t, b.loginFor(k, id))
		delete(b.cookies, "__Host-iam_session")
		if w := b.continueLogin(id); w.Code != http.StatusUnauthorized {
			t.Errorf("no session: %d %s", w.Code, w.Body)
		}
	})
	t.Run("expired", func(t *testing.T) {
		e := newTestEnv(t)
		e.registerApp()
		_, k, b := e.enrolled("alice")
		// The request waits 10 minutes again from the login: 9 minutes on
		// the login page plus 9 on the prompt still give a code.
		id := b.authorize(promptLogin)
		e.clock = e.clock.Add(9 * time.Minute)
		nudged(t, b.loginFor(k, id))
		e.clock = e.clock.Add(9 * time.Minute)
		if _, ok := strings.CutPrefix(redirectOf(t, b.continueLogin(id)), appCB+"?"); !ok {
			t.Error("no code 9 minutes after the login")
		}
		id = b.authorize(promptLogin)
		nudged(t, b.loginFor(k, id))
		e.clock = e.clock.Add(10 * time.Minute)
		if loc := redirectOf(t, b.continueLogin(id)); loc != "/error?reason=expired" {
			t.Errorf("expired: %q", loc)
		}
	})
	t.Run("bad request", func(t *testing.T) {
		e := newTestEnv(t)
		_, _, b := e.enrolled("alice")
		w := b.self(e.api.ContinueLogin, http.MethodPost, "/api/login/continue", map[string]any{"request": "x", "sub": "y"})
		if w.Code != http.StatusBadRequest {
			t.Errorf("unknown field: %d", w.Code)
		}
	})
}
