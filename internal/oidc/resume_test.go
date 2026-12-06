package oidc

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/rbac"
)

// anyBrowser is a browser hash for pending store tests that don't involve
// browsers.
var anyBrowser = sha256.Sum256([]byte("browser"))

// pendingID sends p to /authorize and returns the login page's request ID.
func (e *authEnv) pendingID(method string, p url.Values, sub string) string {
	e.t.Helper()
	loc := e.authorize(method, p, sub).Header().Get("Location")
	id, ok := strings.CutPrefix(loc, "/login?request=")
	if !ok || len(id) != 43 {
		e.t.Fatalf("Location = %q, want the login page", loc)
	}
	return id
}

// resume finishes request id for sub from the test browser.
func (e *authEnv) resume(id, sub string) string {
	e.t.Helper()
	return e.resumeFrom(e.browser, id, sub)
}

// resumeFrom finishes request id for sub from a browser whose
// BrowserCookieName value is browser ("" for none).
func (e *authEnv) resumeFrom(browser, id, sub string) string {
	e.t.Helper()
	r := httptest.NewRequestWithContext(e.t.Context(), http.MethodPost, "/api/login/finish", nil)
	if browser != "" {
		r.AddCookie(&http.Cookie{Name: BrowserCookieName, Value: browser})
	}
	loc, err := e.op.Resume(r, id, sub, e.now)
	if err != nil {
		e.t.Fatal(err)
	}
	return loc
}

// resumed checks that loc is the app's redirect URI base with a code, state
// st-123 and iss, and returns the stored code.
func (e *authEnv) resumed(loc, base string) codeRow {
	e.t.Helper()
	q := appLocation(e.t, loc, base)
	if len(q["code"]) != 1 || q.Has("error") || q.Get("state") != "st-123" {
		e.t.Fatalf("response = %v", q)
	}
	c, ok := e.code(q.Get("code"))
	if !ok {
		e.t.Fatal("code not stored")
	}
	if strings.Contains(e.logs.String(), q.Get("code")) {
		e.t.Error("code in the log")
	}
	return c
}

// PRD §5.3, §5.4, §7: after the login page's passkey ceremony, the pending
// request gets a code for whoever signed in, at that ceremony's auth_time.
// The ceremony is newer than the request, so prompt=login, max_age and an
// id_token_hint naming someone else don't ask again; and the ID is single
// use.
func TestResume(t *testing.T) {
	e := newAuthEnv(t)
	e.signIn(aliceSub)
	e.now = e.now.Add(100 * time.Second) // alice signed in 100 s ago
	hintBob := e.signIDToken(bobSub, nil, "", issuer, "JWT", e.now.Add(10*time.Minute))
	cases := []struct {
		name string
		sub  string // whose session /authorize sees; "" for none
		edit func(url.Values)
		base string
	}{
		{"no session", "", func(url.Values) {}, appCB},
		{"prompt=login", aliceSub, func(p url.Values) { p.Set("prompt", "login") }, appCB},
		{"max_age=0", aliceSub, func(p url.Values) { p.Set("max_age", "0") }, appCB},
		{"max_age=100", aliceSub, func(p url.Values) { p.Set("max_age", "100") }, appCB},
		{"hint for another user", aliceSub, func(p url.Values) { p.Set("id_token_hint", hintBob) }, appCB},
		{"prompt=login, max_age=0 and hint", aliceSub, func(p url.Values) {
			p.Set("prompt", "login")
			p.Set("max_age", "0")
			p.Set("id_token_hint", hintBob)
		}, appCB},
		{"profile, registered query", "", func(p url.Values) {
			p.Set("scope", "openid profile")
			p.Set("redirect_uri", appQueryCB)
		}, appQueryCB},
		{"loopback port kept", "", func(p url.Values) { p.Set("redirect_uri", "http://127.0.0.1:53187/cb") }, "http://127.0.0.1:53187/cb"},
		{"loopback no port", "", func(p url.Values) { p.Set("redirect_uri", loopbackCB) }, loopbackCB},
		{"loopback with a session", aliceSub, func(p url.Values) { p.Set("redirect_uri", "http://127.0.0.1:53187/cb") }, "http://127.0.0.1:53187/cb"},
	}
	for _, method := range methods {
		for _, c := range cases {
			t.Run(method+" "+c.name, func(t *testing.T) {
				p := params()
				c.edit(p)
				id := e.pendingID(method, p, c.sub)
				requested := e.now
				e.now = e.now.Add(30 * time.Second) // the ceremony takes a while
				defer func() { e.now = requested }()
				before := e.count(`SELECT count(*) FROM auth_codes`)

				got := e.resumed(e.resume(id, aliceSub), c.base)
				scope := "openid"
				if p.Get("scope") == "openid profile" {
					scope = "openid profile"
				}
				want := codeRow{"app", c.base, aliceSub, scope, "n-456", challenge, e.now.Unix(), e.now.Add(CodeTTL).Unix()}
				if got != want {
					t.Errorf("stored %+v, want %+v", got, want)
				}
				// Single use: a second login with the same ID gets the
				// error page and no code.
				if loc := e.resume(id, aliceSub); loc != "/error?reason=expired" {
					t.Errorf("second resume: %q", loc)
				}
				if n := e.count(`SELECT count(*) FROM auth_codes`); n != before+1 {
					t.Errorf("%d codes stored, want 1", n-before)
				}
			})
		}
	}
}

// A ceremony for another user than the session's gets that user's code:
// the app checks sub (PRD §5.4).
func TestResumeOtherUser(t *testing.T) {
	e := newAuthEnv(t)
	e.signIn(aliceSub)
	p := params()
	p.Set("prompt", "login")
	id := e.pendingID(http.MethodGet, p, aliceSub)
	if c := e.resumed(e.resume(id, bobSub), appCB); c.sub != bobSub || c.authTime != e.now.Unix() {
		t.Errorf("code for %s at %d, want bob at %d", c.sub, c.authTime, e.now.Unix())
	}
}

// Unknown, expired and evicted IDs, and registrations an admin removed
// while the user signed in, end on the error page without a code
// (PRD §5.4: never redirect to an unverified URI).
func TestResumeRefused(t *testing.T) {
	e := newAuthEnv(t)
	by := audit.Actor{ID: audit.ActorCLI}
	write := func(fn func(tx *audit.Tx) error) {
		t.Helper()
		if err := e.log.Write(t.Context(), e.s, fn); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name string
		id   func() string // runs /authorize and whatever happens before the login ends
		want string
	}{
		{"unknown", func() string { return "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }, "/error?reason=expired"},
		{"empty", func() string { return "" }, "/error?reason=expired"},
		{"expired", func() string {
			id := e.pendingID(http.MethodGet, params(), "")
			e.now = e.now.Add(PendingTTL)
			return id
		}, "/error?reason=expired"},
		{"almost expired", func() string {
			id := e.pendingID(http.MethodGet, params(), "")
			e.now = e.now.Add(PendingTTL - time.Second)
			return id
		}, "code"},
		{"evicted", func() string {
			id := e.pendingID(http.MethodGet, params(), "")
			for range MaxPending {
				e.op.pending.add(authRequest{}, anyBrowser)
			}
			return id
		}, "/error?reason=busy"},
		{"redirect URI removed", func() string {
			p := params()
			p.Set("redirect_uri", appQueryCB)
			id := e.pendingID(http.MethodGet, p, "")
			write(func(tx *audit.Tx) error {
				return rbac.RemoveRedirectURI(t.Context(), tx, by, "app", rbac.KindLogin, appQueryCB)
			})
			return id
		}, "/error?reason=redirect_uri"},
		{"loopback URI removed", func() string {
			p := params()
			p.Set("redirect_uri", "http://127.0.0.1:4000/cb")
			id := e.pendingID(http.MethodGet, p, "")
			write(func(tx *audit.Tx) error {
				return rbac.RemoveRedirectURI(t.Context(), tx, by, "app", rbac.KindLogin, loopbackCB)
			})
			return id
		}, "/error?reason=redirect_uri"},
		{"client deleted", func() string {
			p := params()
			p.Set("client_id", "other")
			p.Set("redirect_uri", otherCB)
			id := e.pendingID(http.MethodGet, p, "")
			write(func(tx *audit.Tx) error { return rbac.DeleteClient(t.Context(), tx, by, "other") })
			return id
		}, "/error?reason=client"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := e.count(`SELECT count(*) FROM auth_codes`)
			id := c.id()
			loc := e.resume(id, aliceSub)
			if c.want == "code" {
				e.resumed(loc, appCB)
				return
			}
			if loc != c.want {
				t.Errorf("Location = %q, want %q", loc, c.want)
			}
			if n := e.count(`SELECT count(*) FROM auth_codes`); n != before {
				t.Errorf("%d codes stored", n-before)
			}
		})
	}
}

// newBrowser returns a fresh BrowserCookieName value for another browser,
// as /authorize would set it.
func newBrowser(t *testing.T) string {
	t.Helper()
	raw := make([]byte, browserIDSize)
	rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw)
}

// PRD §5.2, §5.4; RFC 9700 §4.7: a request ID only works in the browser
// that sent the request to /authorize. Any other browser, with no cookie,
// another browser's cookie or a malformed one, gets the expired-request
// page and no code, and the request stays pending for its own browser.
// Owner request (6 December 2026): a request a flood pushed out gets the
// "busy" error page while the store drops live requests, and "expired"
// once it has dropped none for pendingBusyFor. Another browser's request,
// still pending, gets the same "busy" meanwhile, so the answer doesn't
// tell whether it is still pending; it stays pending for its own browser.
// Without a browser cookie the answer stays "expired". Continue answers
// like Resume. Drops are logged at most once per pendingBusyFor.
func TestResumeBusy(t *testing.T) {
	e := newAuthEnv(t)
	busyLines := func() int { return strings.Count(e.logs.String(), "authorization requests dropped") }
	// No flood: an unknown ID is "expired", and nothing is logged.
	if loc := e.resume("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", aliceSub); loc != "/error?reason=expired" {
		t.Fatalf("unknown ID: %s", loc)
	}
	victim := e.pendingID(http.MethodGet, params(), "")
	e.now = e.now.Add(3 * time.Second)
	for range MaxPending {
		e.op.pending.add(authRequest{}, anyBrowser) // the last one drops the victim's
	}
	others := e.pendingIDFrom("") // a new browser; drops one of the flood's
	othersID := e.op.pending.order.Back().Value.(*pendingEntry).id
	if loc := e.resumeFrom(e.browser, othersID, aliceSub); loc != "/error?reason=busy" {
		t.Errorf("another browser's stored request: %s, want the same as a dropped one", loc)
	}
	if loc := e.resume(victim, aliceSub); loc != "/error?reason=busy" {
		t.Errorf("dropped request: %s", loc)
	}
	if loc := e.resumeFrom("", victim, aliceSub); loc != "/error?reason=expired" {
		t.Errorf("no browser cookie: %s", loc)
	}
	cont := func(id string) string {
		t.Helper()
		r := httptest.NewRequestWithContext(t.Context(), http.MethodPost, "/api/login/continue", nil)
		r.AddCookie(&http.Cookie{Name: BrowserCookieName, Value: e.browser})
		loc, err := e.op.Continue(r, id, aliceSub)
		if err != nil {
			t.Fatal(err)
		}
		return loc
	}
	if loc := cont(victim); loc != "/error?reason=busy" {
		t.Errorf("continue on a dropped request: %s", loc)
	}
	if n := busyLines(); n != 1 || !strings.Contains(e.logs.String(), `"dropped":1,"lasted":"3s"`) {
		t.Errorf("%d log lines, want one with dropped 1, lasted 3s:\n%s", n, e.logs)
	}
	// Once nothing has been dropped for pendingBusyFor, it is "expired".
	e.now = e.now.Add(pendingBusyFor)
	if loc := e.resume(victim, aliceSub); loc != "/error?reason=expired" {
		t.Errorf("a minute after the flood: %s", loc)
	}
	if loc := cont(victim); loc != "/error?reason=expired" {
		t.Errorf("continue a minute after the flood: %s", loc)
	}
	if loc := e.resumeFrom(others, othersID, aliceSub); loc == "/error?reason=busy" || loc == "/error?reason=expired" {
		t.Errorf("own browser's request after the flood: %s", loc)
	}
	if n := busyLines(); n != 1 {
		t.Errorf("%d log lines, want still one", n)
	}
}

// Requests swept because they expired are not dropped ones: no "busy"
// page and no log line for them.
func TestPendingExpiredNotDropped(t *testing.T) {
	now := t0
	logs := new(bytes.Buffer)
	p := newPendingStore(func() time.Time { return now }, slog.New(slog.NewJSONHandler(logs, nil)))
	p.add(authRequest{}, anyBrowser)
	now = now.Add(PendingTTL)
	p.add(authRequest{}, anyBrowser) // sweeps the first
	if p.busy() {
		t.Error("an expired request counted as dropped")
	}
	if logs.Len() != 0 {
		t.Errorf("logged: %s", logs)
	}
}

func TestResumeOtherBrowser(t *testing.T) {
	e := newAuthEnv(t)
	attacker := newBrowser(t)
	own := e.browserAfterAuthorize()
	cases := []struct {
		name    string
		browser func(id string) string // the cookie the other browser sends; "" for none
	}{
		{"no cookie", func(string) string { return "" }},
		{"another browser", func(string) string { return attacker }},
		{"another browser with its own request", func(string) string { return e.pendingIDFrom(attacker) }},
		{"the request ID as cookie", func(id string) string { return id }},
		{"padded", func(string) string { return own + "=" }},
		{"truncated", func(string) string { return own[:42] }},
		{"one byte longer", func(string) string {
			return base64.RawURLEncoding.EncodeToString(append(mustDecode(t, own), 0))
		}},
		{"standard base64", func(string) string { return base64.StdEncoding.EncodeToString(mustDecode(t, own)) }},
	}
	for _, method := range methods {
		for _, c := range cases {
			t.Run(method+" "+c.name, func(t *testing.T) {
				id := e.pendingID(method, params(), "")
				if e.browser != own {
					t.Fatal("the browser's cookie changed")
				}
				browser := c.browser(id)
				before := e.count(`SELECT count(*) FROM auth_codes`)
				pending := e.op.pending.len()

				if loc := e.resumeFrom(browser, id, bobSub); loc != "/error?reason=expired" {
					t.Errorf("Location = %q, want the expired-request page", loc)
				}
				if n := e.count(`SELECT count(*) FROM auth_codes`); n != before {
					t.Errorf("%d codes stored", n-before)
				}
				if n := e.op.pending.len(); n != pending {
					t.Errorf("pending = %d, want %d: the request must stay", n, pending)
				}
				// Its own browser still finishes it.
				if c := e.resumed(e.resume(id, aliceSub), appCB); c.sub != aliceSub {
					t.Errorf("code for %s", c.sub)
				}
			})
		}
	}
}

// browserAfterAuthorize runs one /authorize so that e.browser is set, and
// returns it.
func (e *authEnv) browserAfterAuthorize() string {
	e.t.Helper()
	e.pendingID(http.MethodGet, params(), "")
	return e.browser
}

// pendingIDFrom sends a valid request to /authorize from the browser whose
// cookie is browser, leaves e.browser as it was, and returns that browser's
// cookie after the call (unchanged, as it was valid).
func (e *authEnv) pendingIDFrom(browser string) string {
	e.t.Helper()
	own := e.browser
	defer func() { e.browser = own }()
	e.browser = browser
	e.pendingID(http.MethodGet, params(), "")
	return e.browser
}

func mustDecode(t *testing.T, s string) []byte {
	t.Helper()
	raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// The browser cookie (PRD §5.2's ceremony binding): /authorize sets it only
// when it stores a request, as a __Host- cookie that lives as long as the
// request; a browser keeps one value, so requests from several tabs all
// resume; a malformed value is replaced.
func TestAuthorizeBrowserCookie(t *testing.T) {
	e := newAuthEnv(t)
	cookieOf := func(w *httptest.ResponseRecorder) *http.Cookie {
		t.Helper()
		var found *http.Cookie
		for _, c := range w.Result().Cookies() {
			if c.Name == BrowserCookieName {
				if found != nil {
					t.Fatal("cookie set twice")
				}
				found = c
			}
		}
		return found
	}
	locOf := func(w *httptest.ResponseRecorder) string {
		t.Helper()
		id, ok := strings.CutPrefix(w.Header().Get("Location"), "/login?request=")
		if !ok {
			t.Fatalf("Location = %q, want the login page", w.Header().Get("Location"))
		}
		return id
	}

	for _, method := range methods {
		t.Run(method, func(t *testing.T) {
			e.browser = ""
			w := e.authorize(method, params(), "")
			c := cookieOf(w)
			if c == nil {
				t.Fatal("no browser cookie")
			}
			raw, err := base64.RawURLEncoding.Strict().DecodeString(c.Value)
			if err != nil || len(raw) != browserIDSize {
				t.Errorf("value %q is not %d bytes base64url", c.Value, browserIDSize)
			}
			if !c.Secure || !c.HttpOnly || c.Path != "/" || c.Domain != "" || c.SameSite != http.SameSiteLaxMode ||
				c.MaxAge != int(PendingTTL/time.Second) {
				t.Errorf("cookie = %+v, want __Host- attributes, HttpOnly, Lax, Max-Age %v", c, PendingTTL)
			}
			// Only the hash is kept.
			id := locOf(w)
			e.op.pending.mu.Lock()
			stored := e.op.pending.byID[id].Value.(*pendingEntry).browser
			e.op.pending.mu.Unlock()
			if stored != sha256.Sum256(raw) {
				t.Error("stored browser hash is not the SHA-256 of the cookie value")
			}

			// A second tab: same value, Max-Age refreshed; both resume.
			e.now = e.now.Add(5 * time.Minute)
			w2 := e.authorize(method, params(), "")
			if c2 := cookieOf(w2); c2 == nil || c2.Value != c.Value || c2.MaxAge != int(PendingTTL/time.Second) {
				t.Errorf("second request: cookie %+v, want the same value refreshed", c2)
			}
			id2 := locOf(w2)
			e.resumed(e.resume(id, aliceSub), appCB)
			e.resumed(e.resume(id2, aliceSub), appCB)

			// A malformed cookie is replaced by a new value.
			e.browser = "not-a-valid-value"
			c3 := cookieOf(e.authorize(method, params(), ""))
			if c3 == nil || c3.Value == "not-a-valid-value" || c3.Value == c.Value || len(c3.Value) != 43 {
				t.Errorf("malformed cookie: got %+v, want a new value", c3)
			}
		})
	}

	// No request stored, no cookie: a direct code, prompt=none, errors.
	e.signIn(aliceSub)
	none := params()
	none.Set("prompt", "none")
	badChallenge := params()
	badChallenge.Set("code_challenge_method", "plain")
	unknown := params()
	unknown.Set("client_id", "nope")
	for name, c := range map[string]struct {
		p   url.Values
		sub string
	}{
		"direct code":      {params(), aliceSub},
		"prompt=none":      {none, ""},
		"error to the app": {badChallenge, ""},
		"error page":       {unknown, ""},
	} {
		e.browser = ""
		if got := cookieOf(e.authorize(http.MethodGet, c.p, c.sub)); got != nil {
			t.Errorf("%s set the browser cookie", name)
		}
	}
}

// take with another browser's hash returns nothing and leaves the request.
func TestPendingTakeWrongBrowser(t *testing.T) {
	p := newPendingStore(func() time.Time { return t0 }, slog.New(slog.DiscardHandler))
	other := sha256.Sum256([]byte("other"))
	id := p.add(authRequest{ClientID: "app"}, anyBrowser)
	if _, ok := p.take(id, other); ok {
		t.Fatal("taken by another browser")
	}
	if _, ok := p.take(id, [sha256.Size]byte{}); ok {
		t.Fatal("taken with a zero hash")
	}
	if p.len() != 1 {
		t.Fatalf("len = %d: a wrong browser must not remove the request", p.len())
	}
	if req, ok := p.take(id, anyBrowser); !ok || req.ClientID != "app" {
		t.Fatal("own browser can't take it")
	}
}

// takeHeld returns a request only after hold recorded a login for it, for
// the same user and browser; otherwise the request stays pending. hold
// restarts the request's PendingTTL and refuses requests with max_age.
func TestPendingHold(t *testing.T) {
	now := t0
	p := newPendingStore(func() time.Time { return now }, slog.New(slog.DiscardHandler))
	other := sha256.Sum256([]byte("other"))
	id := p.add(authRequest{ClientID: "app", MaxAge: -1}, anyBrowser)
	if _, _, ok := p.takeHeld(id, anyBrowser, "alice"); ok {
		t.Fatal("taken without a login")
	}
	if p.hold(id, other, "alice", t0) || p.hold("nope", anyBrowser, "alice", t0) {
		t.Fatal("held for another browser or an unknown ID")
	}
	loginAt := t0.Add(time.Minute)
	if !p.hold(id, anyBrowser, "alice", loginAt) {
		t.Fatal("hold failed")
	}
	for name, c := range map[string]struct {
		browser [sha256.Size]byte
		sub     string
	}{
		"other user":    {anyBrowser, "bob"},
		"other browser": {other, "alice"},
		"no user":       {anyBrowser, ""},
	} {
		if _, _, ok := p.takeHeld(id, c.browser, c.sub); ok {
			t.Fatalf("%s took it", name)
		}
	}
	if p.len() != 1 {
		t.Fatalf("len = %d: a refused takeHeld must leave the request", p.len())
	}
	req, at, ok := p.takeHeld(id, anyBrowser, "alice")
	if !ok || req.ClientID != "app" || !at.Equal(loginAt) {
		t.Fatalf("takeHeld = %v %v %v", req, at, ok)
	}
	if _, _, ok := p.takeHeld(id, anyBrowser, "alice"); ok {
		t.Fatal("taken twice")
	}

	// hold restarts the wait: PendingTTL from the hold, not from add.
	id = p.add(authRequest{ClientID: "app", MaxAge: -1}, anyBrowser)
	now = now.Add(PendingTTL - time.Second)
	p.hold(id, anyBrowser, "alice", now)
	now = now.Add(PendingTTL - time.Second)
	if _, _, ok := p.takeHeld(id, anyBrowser, "alice"); !ok {
		t.Fatal("not taken within PendingTTL of the hold")
	}
	id = p.add(authRequest{ClientID: "app", MaxAge: -1}, anyBrowser)
	p.hold(id, anyBrowser, "alice", now)
	now = now.Add(PendingTTL)
	if _, _, ok := p.takeHeld(id, anyBrowser, "alice"); ok {
		t.Fatal("taken PendingTTL after the hold")
	}

	// max_age: never held.
	for _, maxAge := range []int{0, 3600} {
		id = p.add(authRequest{ClientID: "app", MaxAge: maxAge}, anyBrowser)
		if p.hold(id, anyBrowser, "alice", now) {
			t.Fatalf("max_age=%d held", maxAge)
		}
		if _, ok := p.take(id, anyBrowser); !ok {
			t.Fatal("a refused hold must leave the request")
		}
	}
}
