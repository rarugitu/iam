package oidc

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
	"unsafe"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/session"
)

const (
	appCB      = "https://app.example.com/cb"
	appQueryCB = "https://app.example.com/cb?tenant=a&x=1"
	loopbackCB = "http://127.0.0.1/cb"
	logoutCB   = "https://app.example.com/bye"
	otherCB    = "https://other.example.com/cb"
	aliceSub   = "01900000-0000-7000-8000-00000000a11c"
	bobSub     = "01900000-0000-7000-8000-000000000b0b"
	carolSub   = "01900000-0000-7000-8000-0000000ca201"
)

// challenge is a valid S256 code challenge (RFC 7636 appendix B).
const challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"

// authEnv adds clients, users and sessions to env.
type authEnv struct {
	*env
	sessions map[string]string // sub → session ID
	browser  string            // the test browser's BrowserCookieName value; "" until /authorize sets it
}

func newAuthEnv(t testing.TB) *authEnv { return newAuthEnvFrom(t, "") }

// newAuthEnvFrom is newAuthEnv over a copy of the database file seed.
func newAuthEnvFrom(t testing.TB, seed string) *authEnv {
	t.Helper()
	e := &authEnv{env: newEnvFrom(t, seed), sessions: map[string]string{}}
	by := audit.Actor{ID: audit.ActorCLI}
	ctx := t.Context()
	err := e.log.Write(ctx, e.s, func(tx *audit.Tx) error {
		for _, c := range []struct{ client, kind, uri string }{
			{"app", rbac.KindLogin, appCB},
			{"app", rbac.KindLogin, appQueryCB},
			{"app", rbac.KindLogin, loopbackCB},
			{"app", rbac.KindPostLogout, logoutCB},
			{"other", rbac.KindLogin, otherCB},
		} {
			if err := rbac.CreateClient(ctx, tx, by, c.client); err != nil && err != rbac.ErrExists {
				return err
			}
			if err := rbac.AddRedirectURI(ctx, tx, by, c.client, c.kind, c.uri); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	e.exec(`INSERT INTO users (sub, username, status) VALUES (?, 'alice', 'active'), (?, 'bob', 'active'), (?, 'carol', 'disabled')`,
		aliceSub, bobSub, carolSub)
	return e
}

func (e *authEnv) exec(query string, args ...any) {
	e.t.Helper()
	err := e.s.Write(e.t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(e.t.Context(), query, args...)
		return err
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

func (e *authEnv) count(query string, args ...any) int {
	e.t.Helper()
	var n int
	err := e.s.Read(e.t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(e.t.Context(), query, args...).Scan(&n)
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return n
}

// signIn creates a session for sub at e.now, as a passkey login does.
func (e *authEnv) signIn(sub string) {
	e.t.Helper()
	err := e.s.Write(e.t.Context(), func(tx *sql.Tx) error {
		id, err := session.Create(e.t.Context(), tx, e.now, sub)
		e.sessions[sub] = id
		return err
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

// params is a valid authorization request for client app.
func params() url.Values {
	return url.Values{
		"client_id":             {"app"},
		"redirect_uri":          {appCB},
		"response_type":         {"code"},
		"scope":                 {"openid"},
		"state":                 {"st-123"},
		"nonce":                 {"n-456"},
		"code_challenge":        {challenge},
		"code_challenge_method": {"S256"},
	}
}

// authorize sends p to /authorize with GET (query) or POST (form), with
// sub's session cookie when sub is not "". A POST without the session
// cookie must bounce to GET /authorize with p (see TestAuthorizePostBounce);
// authorize checks that and follows it as the browser would, so callers
// see the final answer.
func (e *authEnv) authorize(method string, p url.Values, sub string) *httptest.ResponseRecorder {
	e.t.Helper()
	w := e.authorizeOnce(method, p, sub)
	if method != http.MethodPost || sub != "" || strings.HasPrefix(w.Header().Get("Location"), "/error?") {
		return w // iam's error page comes before the bounce
	}
	q := bounced(e.t, w, p)
	return e.authorizeOnce(http.MethodGet, q, "")
}

// bounced checks that w repeats a cookieless POST of p as GET /authorize
// with exactly p and touches no cookie, and returns the GET's query.
func bounced(t testing.TB, w *httptest.ResponseRecorder, p url.Values) url.Values {
	t.Helper()
	loc := w.Header().Get("Location")
	rest, ok := strings.CutPrefix(loc, "/authorize?")
	if !ok {
		t.Fatalf("POST without session cookie: Location = %.120q, want GET /authorize", loc)
	}
	q, err := url.ParseQuery(rest)
	if err != nil {
		t.Fatal(err)
	}
	if q.Encode() != p.Encode() {
		t.Fatalf("bounce query = %.120q, want %.120q", q.Encode(), p.Encode())
	}
	if c := w.Result().Cookies(); len(c) != 0 {
		t.Fatalf("the bounce set cookies: %v", c)
	}
	return q
}

// authorizeOnce is authorize without following a bounce.
func (e *authEnv) authorizeOnce(method string, p url.Values, sub string) *httptest.ResponseRecorder {
	e.t.Helper()
	var r *http.Request
	if method == http.MethodPost {
		r = httptest.NewRequest(method, "/authorize", strings.NewReader(p.Encode()))
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	} else {
		r = httptest.NewRequest(method, "/authorize?"+p.Encode(), nil)
	}
	if sub != "" {
		r.AddCookie(&http.Cookie{Name: session.CookieName, Value: e.sessions[sub]})
	}
	if e.browser != "" {
		r.AddCookie(&http.Cookie{Name: BrowserCookieName, Value: e.browser})
	}
	w := httptest.NewRecorder()
	e.op.Authorize(w, r)
	checkBare(e.t, method, w)
	for _, c := range w.Result().Cookies() {
		if c.Name == BrowserCookieName {
			e.browser = c.Value
		}
	}
	return w
}

// checkBare checks that w is a bare, uncached redirect (PRD §5.4: never
// HTML, so prompt=none works in a hidden iframe).
func checkBare(t testing.TB, method string, w *httptest.ResponseRecorder) {
	t.Helper()
	want := http.StatusFound
	if method == http.MethodPost {
		want = http.StatusSeeOther
	}
	if w.Code != want {
		t.Fatalf("status = %d, want %d (Location %q)", w.Code, want, w.Header().Get("Location"))
	}
	if w.Body.Len() != 0 || w.Header().Get("Content-Type") != "" {
		t.Errorf("redirect has a body: %q %q", w.Header().Get("Content-Type"), w.Body)
	}
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store", got)
	}
}

// appResponse splits a redirect to the app into the URI without the
// response parameters and the response parameters. It fails unless the
// redirect goes to base.
func appResponse(t testing.TB, w *httptest.ResponseRecorder, base string) url.Values {
	t.Helper()
	return appLocation(t, w.Header().Get("Location"), base)
}

// appLocation is appResponse for a Location value.
func appLocation(t testing.TB, loc, base string) url.Values {
	t.Helper()
	sep := "?"
	if strings.Contains(base, "?") {
		sep = "&"
	}
	rest, ok := strings.CutPrefix(loc, base+sep)
	if !ok {
		t.Fatalf("Location = %q, want %s%s…", loc, base, sep)
	}
	q, err := url.ParseQuery(rest)
	if err != nil {
		t.Fatal(err)
	}
	if q.Get("iss") != issuer {
		t.Errorf("iss = %q, want %q (RFC 9207)", q.Get("iss"), issuer)
	}
	return q
}

var methods = []string{http.MethodGet, http.MethodPost}

// PRD §5.4: an invalid client_id or redirect_uri, client_id=iam, or an
// unreadable request shows iam's error page and never redirects to the app.
func TestAuthorizeErrorPage(t *testing.T) {
	e := newAuthEnv(t)
	e.signIn(aliceSub)
	with := func(name string, values ...string) url.Values {
		p := params()
		if values == nil {
			p.Del(name)
		} else {
			p[name] = values
		}
		return p
	}
	cases := []struct {
		name   string
		p      url.Values
		reason string
	}{
		{"no client_id", with("client_id"), "client"},
		{"empty client_id", with("client_id", ""), "client"},
		{"unknown client", with("client_id", "nope"), "client"},
		{"client iam", with("client_id", "iam"), "client"},
		{"invalid client_id", with("client_id", "App"), "client"},
		{"client_id twice", with("client_id", "app", "app"), "client"},
		{"no redirect_uri", with("redirect_uri"), "redirect_uri"},
		{"empty redirect_uri", with("redirect_uri", ""), "redirect_uri"},
		{"redirect_uri twice", with("redirect_uri", appCB, appCB), "redirect_uri"},
		{"trailing slash", with("redirect_uri", appCB+"/"), "redirect_uri"},
		{"http instead of https", with("redirect_uri", "http://app.example.com/cb"), "redirect_uri"},
		{"other port", with("redirect_uri", "https://app.example.com:8443/cb"), "redirect_uri"},
		{"upper case host", with("redirect_uri", "https://APP.example.com/cb"), "redirect_uri"},
		{"extra query", with("redirect_uri", appCB+"?x=1"), "redirect_uri"},
		{"registered query reordered", with("redirect_uri", "https://app.example.com/cb?x=1&tenant=a"), "redirect_uri"},
		{"fragment", with("redirect_uri", appCB+"#x"), "redirect_uri"},
		{"other client's URI", with("redirect_uri", otherCB), "redirect_uri"},
		{"post-logout URI", with("redirect_uri", logoutCB), "redirect_uri"},
		{"loopback other path", with("redirect_uri", "http://127.0.0.1:5000/cb2"), "redirect_uri"},
		{"loopback other host", with("redirect_uri", "http://localhost:5000/cb"), "redirect_uri"},
		{"loopback https", with("redirect_uri", "https://127.0.0.1:5000/cb"), "redirect_uri"},
		// The client is checked first, and nothing else can turn an
		// error page into a redirect.
		{"unknown client and bad URI", with("client_id", "nope"), "client"},
		{"client iam with prompt=none", func() url.Values { p := with("client_id", "iam"); p.Set("prompt", "none"); return p }(), "client"},
		{"bad URI with request", func() url.Values { p := with("redirect_uri", otherCB); p.Set("request", "x.y.z"); return p }(), "redirect_uri"},
	}
	for _, method := range methods {
		for _, c := range cases {
			t.Run(method+" "+c.name, func(t *testing.T) {
				for _, sub := range []string{"", aliceSub} {
					w := e.authorize(method, c.p, sub)
					if got, want := w.Header().Get("Location"), "/error?reason="+c.reason; got != want {
						t.Errorf("signed in %v: Location = %q, want %q", sub != "", got, want)
					}
				}
			})
		}
	}
	// A query that can't be parsed.
	w := httptest.NewRecorder()
	e.op.Authorize(w, httptest.NewRequest(http.MethodGet, "/authorize?client_id=app&redirect_uri=%zz", nil))
	checkBare(t, http.MethodGet, w)
	if got := w.Header().Get("Location"); got != "/error?reason=request" {
		t.Errorf("bad query: Location = %q", got)
	}
	// A POST body that isn't a form is an empty request.
	r := httptest.NewRequest(http.MethodPost, "/authorize?"+params().Encode(), strings.NewReader(`{"client_id":"app"}`))
	r.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	e.op.Authorize(w, r)
	checkBare(t, http.MethodPost, w)
	if got := w.Header().Get("Location"); got != "/error?reason=client" {
		t.Errorf("POST with query only: Location = %q, want the error page (POST reads the body)", got)
	}
	if n := e.count(`SELECT count(*) FROM auth_codes`); n != 0 {
		t.Errorf("%d codes issued", n)
	}
}

// Every other bad request goes back to the app as an RFC 6749 §4.1.2.1
// error with state and iss, and issues no code (PRD §5.4).
func TestAuthorizeErrorRedirect(t *testing.T) {
	e := newAuthEnv(t)
	e.signIn(aliceSub)
	long := strings.Repeat("a", maxEchoed+1)
	cases := []struct {
		name      string
		edit      func(url.Values)
		err       string
		wantState bool
	}{
		{"request object", func(p url.Values) { p.Set("request", "eyJhbGciOiJub25lIn0.e30.") }, "request_not_supported", true},
		{"request_uri", func(p url.Values) { p.Set("request_uri", "https://app.example.com/req") }, "request_uri_not_supported", true},
		{"request object second", func(p url.Values) { p["request"] = []string{"", "x.y.z"} }, "request_not_supported", true},
		{"request_uri twice", func(p url.Values) { p["request_uri"] = []string{"https://a/1", "https://a/2"} }, "request_uri_not_supported", true},
		{"request object without response_type", func(p url.Values) { p.Del("response_type"); p.Set("request", "x") }, "request_not_supported", true},
		{"no response_type", func(p url.Values) { p.Del("response_type") }, "invalid_request", true},
		{"response_type token", func(p url.Values) { p.Set("response_type", "token") }, "unsupported_response_type", true},
		{"response_type code id_token", func(p url.Values) { p.Set("response_type", "code id_token") }, "unsupported_response_type", true},
		{"response_type id_token", func(p url.Values) { p.Set("response_type", "id_token") }, "unsupported_response_type", true},
		{"no scope", func(p url.Values) { p.Del("scope") }, "invalid_scope", true},
		{"scope without openid", func(p url.Values) { p.Set("scope", "profile email") }, "invalid_scope", true},
		{"scope OpenID", func(p url.Values) { p.Set("scope", "OpenID") }, "invalid_scope", true},
		{"no PKCE", func(p url.Values) { p.Del("code_challenge"); p.Del("code_challenge_method") }, "invalid_request", true},
		{"no code_challenge_method", func(p url.Values) { p.Del("code_challenge_method") }, "invalid_request", true},
		{"PKCE plain", func(p url.Values) { p.Set("code_challenge_method", "plain") }, "invalid_request", true},
		{"PKCE s256", func(p url.Values) { p.Set("code_challenge_method", "s256") }, "invalid_request", true},
		{"no code_challenge", func(p url.Values) { p.Del("code_challenge") }, "invalid_request", true},
		{"short code_challenge", func(p url.Values) { p.Set("code_challenge", challenge[:42]) }, "invalid_request", true},
		{"long code_challenge", func(p url.Values) { p.Set("code_challenge", challenge+"A") }, "invalid_request", true},
		{"padded code_challenge", func(p url.Values) { p.Set("code_challenge", challenge[:42]+"=") }, "invalid_request", true},
		{"std base64 code_challenge", func(p url.Values) { p.Set("code_challenge", challenge[:42]+"+") }, "invalid_request", true},
		{"scope twice", func(p url.Values) { p["scope"] = []string{"openid", "openid"} }, "invalid_request", true},
		{"response_type twice", func(p url.Values) { p["response_type"] = []string{"code", "code"} }, "invalid_request", true},
		{"code_challenge twice", func(p url.Values) { p["code_challenge"] = []string{challenge, challenge} }, "invalid_request", true},
		{"nonce twice", func(p url.Values) { p["nonce"] = []string{"a", "b"} }, "invalid_request", true},
		{"prompt twice", func(p url.Values) { p["prompt"] = []string{"none", "none"} }, "invalid_request", true},
		{"max_age twice", func(p url.Values) { p["max_age"] = []string{"1", "1"} }, "invalid_request", true},
		{"prompt none login", func(p url.Values) { p.Set("prompt", "none login") }, "invalid_request", true},
		{"prompt consent none", func(p url.Values) { p.Set("prompt", "consent none") }, "invalid_request", true},
		{"max_age negative", func(p url.Values) { p.Set("max_age", "-1") }, "invalid_request", true},
		{"max_age plus", func(p url.Values) { p.Set("max_age", "+5") }, "invalid_request", true},
		{"max_age word", func(p url.Values) { p.Set("max_age", "ten") }, "invalid_request", true},
		{"max_age overflow", func(p url.Values) { p.Set("max_age", "99999999999999999999") }, "invalid_request", true},
		{"nonce too long", func(p url.Values) { p.Set("nonce", long) }, "invalid_request", true},
		// A repeated or oversized state is not echoed.
		{"state too long", func(p url.Values) { p.Set("state", long) }, "invalid_request", false},
		{"state twice", func(p url.Values) { p["state"] = []string{"a", "b"} }, "invalid_request", false},
		// prompt=none without a session is login_required (below), but a
		// broken request is reported as such first.
		{"prompt none with PKCE plain", func(p url.Values) { p.Set("prompt", "none"); p.Set("code_challenge_method", "plain") }, "invalid_request", true},
	}
	for _, method := range methods {
		for _, c := range cases {
			t.Run(method+" "+c.name, func(t *testing.T) {
				p := params()
				c.edit(p)
				w := e.authorize(method, p, aliceSub)
				q := appResponse(t, w, appCB)
				if q.Get("error") != c.err {
					t.Errorf("error = %q, want %q", q.Get("error"), c.err)
				}
				if q.Get("error_description") == "" {
					t.Errorf("no error_description")
				}
				if q.Has("code") {
					t.Errorf("error response carries a code")
				}
				if got, want := q.Get("state"), map[bool]string{true: "st-123", false: ""}[c.wantState]; got != want || len(q["state"]) > 1 {
					t.Errorf("state = %q, want %q", q["state"], want)
				}
			})
		}
	}
	// Without state, none comes back; a registered query is kept.
	p := params()
	p.Del("state")
	p.Set("redirect_uri", appQueryCB)
	p.Set("response_type", "token")
	q := appResponse(t, e.authorize(http.MethodGet, p, aliceSub), appQueryCB)
	if q.Has("state") || q.Get("error") != "unsupported_response_type" {
		t.Errorf("response = %v", q)
	}
	if n := e.count(`SELECT count(*) FROM auth_codes`); n != 0 {
		t.Errorf("%d codes issued", n)
	}
}

type codeRow struct {
	clientID, redirectURI, sub, scope, nonce, challenge string
	authTime, expiresAt                                 int64
}

func (e *authEnv) code(code string) (codeRow, bool) {
	e.t.Helper()
	raw, err := base64.RawURLEncoding.Strict().DecodeString(code)
	if err != nil || len(raw) != 32 {
		e.t.Fatalf("code %q is not 32 bytes base64url", code)
	}
	hash := sha256.Sum256(raw)
	var c codeRow
	found := false
	err = e.s.Read(e.t.Context(), func(tx *sql.Tx) error {
		err := tx.QueryRowContext(e.t.Context(), `
			SELECT client_id, redirect_uri, user_sub, scope, nonce, code_challenge, auth_time, expires_at
			FROM auth_codes WHERE code_hash = ?`, hash[:]).
			Scan(&c.clientID, &c.redirectURI, &c.sub, &c.scope, &c.nonce, &c.challenge, &c.authTime, &c.expiresAt)
		if err == sql.ErrNoRows {
			return nil
		}
		found = err == nil
		return err
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return c, found
}

// A valid request with a session issues a single code, stored hashed, and
// redirects with code, state and iss (PRD §5.4, §5.5, §6).
func TestAuthorizeCode(t *testing.T) {
	e := newAuthEnv(t)
	e.signIn(aliceSub)
	signedInAt := e.now
	e.now = e.now.Add(time.Minute)
	cases := []struct {
		name     string
		edit     func(url.Values)
		base     string // the redirect URI the response goes to
		scope    string
		nonce    string
		hasState bool
	}{
		{"minimal", func(url.Values) {}, appCB, "openid", "n-456", true},
		{"profile granted", func(p url.Values) { p.Set("scope", "profile openid") }, appCB, "openid profile", "n-456", true},
		{"unknown scopes ignored", func(p url.Values) { p.Set("scope", "openid email  offline_access profile") }, appCB, "openid profile", "n-456", true},
		{"no nonce, no state", func(p url.Values) { p.Del("nonce"); p.Del("state") }, appCB, "openid", "", false},
		{"empty values count as omitted", func(p url.Values) { p.Set("nonce", ""); p.Set("state", ""); p.Set("prompt", ""); p.Set("max_age", "") }, appCB, "openid", "", false},
		{"registered query kept", func(p url.Values) { p.Set("redirect_uri", appQueryCB) }, appQueryCB, "openid", "n-456", true},
		{"loopback any port", func(p url.Values) { p.Set("redirect_uri", "http://127.0.0.1:53187/cb") }, "http://127.0.0.1:53187/cb", "openid", "n-456", true},
		{"loopback no port", func(p url.Values) { p.Set("redirect_uri", loopbackCB) }, loopbackCB, "openid", "n-456", true},
		{"ignored parameters", func(p url.Values) {
			for k, v := range map[string]string{
				"claims": `{"id_token":{"email":null}}`, "login_hint": "bob", "acr_values": "urn:x",
				"display": "popup", "ui_locales": "de", "claims_locales": "de", "response_mode": "query",
				"prompt": "consent select_account", "unknown": "x",
			} {
				p.Set(k, v)
			}
			p["unknown2"] = []string{"a", "b"}
		}, appCB, "openid", "n-456", true},
		{"max_age long", func(p url.Values) { p.Set("max_age", "61") }, appCB, "openid", "n-456", true},
		{"max_age leading zeros", func(p url.Values) { p.Set("max_age", "0061") }, appCB, "openid", "n-456", true},
	}
	seen := map[string]bool{}
	for _, method := range methods {
		for _, c := range cases {
			t.Run(method+" "+c.name, func(t *testing.T) {
				p := params()
				c.edit(p)
				q := appResponse(t, e.authorize(method, p, aliceSub), c.base)
				code := q.Get("code")
				if len(q["code"]) != 1 || q.Has("error") {
					t.Fatalf("response = %v", q)
				}
				if seen[code] {
					t.Fatalf("code reused")
				}
				seen[code] = true
				if c.hasState != q.Has("state") || (c.hasState && q.Get("state") != "st-123") {
					t.Errorf("state = %q", q["state"])
				}
				got, ok := e.code(code)
				if !ok {
					t.Fatal("code not stored")
				}
				want := codeRow{"app", c.base, aliceSub, c.scope, c.nonce, challenge, signedInAt.Unix(), e.now.Add(60 * time.Second).Unix()}
				if got != want {
					t.Errorf("stored %+v, want %+v", got, want)
				}
			})
		}
	}
	// Only hashes are stored, and codes never reach the log.
	for code := range seen {
		if n := e.count(`SELECT count(*) FROM auth_codes WHERE CAST(code_hash AS TEXT) = ? OR redirect_uri LIKE ?`, code, "%"+code+"%"); n != 0 {
			t.Errorf("code stored in clear")
		}
		if strings.Contains(e.logs.String(), code) {
			t.Errorf("code in the log")
		}
	}
	// Issuing sweeps expired codes.
	e.now = e.now.Add(CodeTTL)
	appResponse(t, e.authorize(http.MethodGet, params(), aliceSub), appCB)
	if n := e.count(`SELECT count(*) FROM auth_codes`); n != 1 {
		t.Errorf("%d codes after the sweep, want 1", n)
	}
}

// signIDToken signs an ID token for sub with key (default: the active key).
func (e *authEnv) signIDToken(sub string, key *rsa.PrivateKey, kid, iss, typ string, exp time.Time) string {
	e.t.Helper()
	if key == nil {
		err := e.s.Read(e.t.Context(), func(tx *sql.Tx) error {
			s, err := e.k.Active(e.t.Context(), tx, e.now)
			key, kid = s.Key, s.Kid
			return err
		})
		if err != nil {
			e.t.Fatal(err)
		}
	}
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType(typ)).WithHeader("kid", kid)
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, opts)
	if err != nil {
		e.t.Fatal(err)
	}
	tok, err := jwt.Signed(signer).Claims(jwt.Claims{
		Issuer: iss, Subject: sub, Audience: jwt.Audience{"app"},
		IssuedAt: jwt.NewNumericDate(exp.Add(-10 * time.Minute)), Expiry: jwt.NewNumericDate(exp),
	}).Serialize()
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

func (e *authEnv) activeKid() string {
	e.t.Helper()
	var kid string
	err := e.s.Read(e.t.Context(), func(tx *sql.Tx) error {
		s, err := e.k.Active(e.t.Context(), tx, e.now)
		kid = s.Kid
		return err
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return kid
}

// PRD §5.3, §5.4: sessions, prompt=none, prompt=login, max_age and
// id_token_hint decide between a code, login_required and the login page.
func TestAuthorizeSession(t *testing.T) {
	e := newAuthEnv(t)
	e.signIn(aliceSub)
	e.signIn(bobSub)
	e.signIn(carolSub) // disabled: her session doesn't count
	e.exec(`INSERT INTO users (sub, username, status) VALUES ('01900000-0000-7000-8000-0000000de1e7', 'dave', 'active')`)
	e.signIn("01900000-0000-7000-8000-0000000de1e7")
	e.exec(`DELETE FROM users WHERE username = 'dave'`)
	e.sessions["gone"] = e.sessions["01900000-0000-7000-8000-0000000de1e7"]
	e.sessions["garbage"] = "not-a-session"
	e.now = e.now.Add(100 * time.Second) // alice and bob signed in 100 s ago

	other, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	kid := e.activeKid()
	hintAlice := e.signIDToken(aliceSub, nil, "", issuer, "JWT", e.now.Add(10*time.Minute))
	hintBob := e.signIDToken(bobSub, nil, "", issuer, "JWT", e.now.Add(10*time.Minute))
	expiredBob := e.signIDToken(bobSub, nil, "", issuer, "JWT", e.now.Add(-24*time.Hour))
	// Hints iam can't verify count as missing.
	forgedBob := e.signIDToken(bobSub, other, kid, issuer, "JWT", e.now.Add(10*time.Minute))
	unknownKidBob := e.signIDToken(bobSub, other, "nope", issuer, "JWT", e.now.Add(10*time.Minute))
	otherIssBob := e.signIDToken(bobSub, nil, "", "https://evil.example.com", "JWT", e.now.Add(10*time.Minute))
	accessBob := e.signIDToken(bobSub, nil, "", issuer, "at+jwt", e.now.Add(10*time.Minute))
	parts := strings.Split(hintBob, ".")
	noneBob := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`)) + "." + parts[1] + "."

	const (
		code     = "code"
		required = "login_required"
		login    = "login page"
	)
	cases := []struct {
		name string
		sub  string // whose session the browser presents; "" for none
		edit func(url.Values)
		want string
	}{
		{"session", aliceSub, nil, code},
		{"no session", "", nil, login},
		{"no session, prompt=none", "", func(p url.Values) { p.Set("prompt", "none") }, required},
		{"unknown session", "garbage", nil, login},
		{"unknown session, prompt=none", "garbage", func(p url.Values) { p.Set("prompt", "none") }, required},
		{"disabled user", carolSub, nil, login},
		{"disabled user, prompt=none", carolSub, func(p url.Values) { p.Set("prompt", "none") }, required},
		{"deleted user, prompt=none", "gone", func(p url.Values) { p.Set("prompt", "none") }, required},
		{"session, prompt=none", aliceSub, func(p url.Values) { p.Set("prompt", "none") }, code},
		{"prompt=login", aliceSub, func(p url.Values) { p.Set("prompt", "login") }, login},
		{"prompt=login consent", aliceSub, func(p url.Values) { p.Set("prompt", "consent login") }, login},
		{"max_age=0", aliceSub, func(p url.Values) { p.Set("max_age", "0") }, login},
		{"max_age=99", aliceSub, func(p url.Values) { p.Set("max_age", "99") }, login},
		{"max_age=100", aliceSub, func(p url.Values) { p.Set("max_age", "100") }, login},
		{"max_age=101", aliceSub, func(p url.Values) { p.Set("max_age", "101") }, code},
		{"max_age=100, prompt=none", aliceSub, func(p url.Values) { p.Set("max_age", "100"); p.Set("prompt", "none") }, required},
		{"max_age=101, prompt=none", aliceSub, func(p url.Values) { p.Set("max_age", "101"); p.Set("prompt", "none") }, code},
		{"hint for the user", aliceSub, func(p url.Values) { p.Set("id_token_hint", hintAlice) }, code},
		{"hint for the user, prompt=none", aliceSub, func(p url.Values) { p.Set("id_token_hint", hintAlice); p.Set("prompt", "none") }, code},
		{"hint for another user", aliceSub, func(p url.Values) { p.Set("id_token_hint", hintBob) }, login},
		{"hint for another user, prompt=none", aliceSub, func(p url.Values) { p.Set("id_token_hint", hintBob); p.Set("prompt", "none") }, required},
		{"expired hint for another user, prompt=none", aliceSub, func(p url.Values) { p.Set("id_token_hint", expiredBob); p.Set("prompt", "none") }, required},
		{"hint without session, prompt=none", "", func(p url.Values) { p.Set("id_token_hint", hintAlice); p.Set("prompt", "none") }, required},
		{"forged hint", aliceSub, func(p url.Values) { p.Set("id_token_hint", forgedBob); p.Set("prompt", "none") }, code},
		{"unknown kid hint", aliceSub, func(p url.Values) { p.Set("id_token_hint", unknownKidBob); p.Set("prompt", "none") }, code},
		{"other issuer hint", aliceSub, func(p url.Values) { p.Set("id_token_hint", otherIssBob); p.Set("prompt", "none") }, code},
		{"access token as hint", aliceSub, func(p url.Values) { p.Set("id_token_hint", accessBob); p.Set("prompt", "none") }, code},
		{"alg none hint", aliceSub, func(p url.Values) { p.Set("id_token_hint", noneBob); p.Set("prompt", "none") }, code},
		{"garbage hint", aliceSub, func(p url.Values) { p.Set("id_token_hint", "x.y.z"); p.Set("prompt", "none") }, code},
	}
	for _, method := range methods {
		for _, c := range cases {
			t.Run(method+" "+c.name, func(t *testing.T) {
				p := params()
				if c.edit != nil {
					c.edit(p)
				}
				before := e.op.pending.len()
				w := e.authorize(method, p, c.sub)
				loc := w.Header().Get("Location")
				switch c.want {
				case login:
					id, ok := strings.CutPrefix(loc, "/login?request=")
					if !ok || len(id) != 43 {
						t.Fatalf("Location = %q, want the login page", loc)
					}
					if e.op.pending.len() != before+1 {
						t.Errorf("request not stored")
					}
				case required:
					q := appResponse(t, w, appCB)
					if q.Get("error") != "login_required" || q.Get("state") != "st-123" || q.Has("code") {
						t.Errorf("response = %v", q)
					}
					if e.op.pending.len() != before {
						t.Errorf("prompt=none stored a pending request")
					}
				case code:
					q := appResponse(t, w, appCB)
					if !q.Has("code") || q.Has("error") {
						t.Fatalf("response = %v", q)
					}
					if row, _ := e.code(q.Get("code")); row.sub != c.sub {
						t.Errorf("code for %s, want %s", row.sub, c.sub)
					}
				}
				// A cookie that is no longer a session is cleared.
				cleared := strings.Contains(w.Header().Get("Set-Cookie"), session.CookieName+"=;")
				if wantClear := c.sub != "" && c.sub != aliceSub; cleared != wantClear {
					t.Errorf("cookie cleared = %v, want %v", cleared, wantClear)
				}
			})
		}
	}
}

// PRD §5.3: /authorize counts as session activity, silent renewal included,
// so an app tab keeps the session alive past the idle timeout.
func TestAuthorizeKeepsSessionAlive(t *testing.T) {
	e := newAuthEnv(t)
	e.signIn(aliceSub)
	p := params()
	p.Set("prompt", "none")
	for range 3 {
		e.now = e.now.Add(session.IdleTimeout - time.Minute)
		q := appResponse(t, e.authorize(http.MethodGet, p, aliceSub), appCB)
		if !q.Has("code") {
			t.Fatalf("renewal failed: %v", q)
		}
	}
	e.now = e.now.Add(session.IdleTimeout)
	if q := appResponse(t, e.authorize(http.MethodGet, p, aliceSub), appCB); q.Get("error") != "login_required" {
		t.Errorf("after the idle timeout: %v", q)
	}
}

// PRD §6, §7: the pending store is capped, oldest first, entries expire
// after 10 min and are single use.
func TestPendingStore(t *testing.T) {
	now := t0
	p := newPendingStore(func() time.Time { return now })
	first := p.add(authRequest{ClientID: "first"}, anyBrowser)
	second := p.add(authRequest{ClientID: "second"}, anyBrowser)
	if req, ok := p.take(second, anyBrowser); !ok || req.ClientID != "second" {
		t.Fatalf("take = %v %v", req, ok)
	}
	if _, ok := p.take(second, anyBrowser); ok {
		t.Errorf("taken twice")
	}
	if _, ok := p.take("nope", anyBrowser); ok {
		t.Errorf("unknown ID taken")
	}
	// A flood stays within the cap and evicts the oldest.
	var last string
	for range MaxPending + 50 {
		last = p.add(authRequest{}, anyBrowser)
	}
	if n := p.len(); n != MaxPending {
		t.Errorf("len = %d, want %d", n, MaxPending)
	}
	if _, ok := p.take(first, anyBrowser); ok {
		t.Errorf("oldest entry not evicted")
	}
	if _, ok := p.take(last, anyBrowser); !ok {
		t.Errorf("newest entry missing")
	}
	// Expiry.
	p = newPendingStore(func() time.Time { return now })
	a := p.add(authRequest{}, anyBrowser)
	now = now.Add(PendingTTL - time.Second)
	b := p.add(authRequest{}, anyBrowser)
	now = now.Add(time.Second)
	if _, ok := p.take(a, anyBrowser); ok {
		t.Errorf("expired entry taken")
	}
	if _, ok := p.take(b, anyBrowser); !ok {
		t.Errorf("live entry missing")
	}
	p.add(authRequest{}, anyBrowser)
	now = now.Add(PendingTTL)
	p.add(authRequest{}, anyBrowser)
	if n := p.len(); n != 1 {
		t.Errorf("expired entries kept: len = %d", n)
	}
}

// HEAD matches the GET route but must not issue a code.
func TestAuthorizeHead(t *testing.T) {
	e := newAuthEnv(t)
	e.signIn(aliceSub)
	r := httptest.NewRequest(http.MethodHead, "/authorize?"+params().Encode(), nil)
	r.AddCookie(&http.Cookie{Name: session.CookieName, Value: e.sessions[aliceSub]})
	w := httptest.NewRecorder()
	e.op.Authorize(w, r)
	if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Location") != "" {
		t.Errorf("HEAD: %d %q", w.Code, w.Header().Get("Location"))
	}
	if n := e.count(`SELECT count(*) FROM auth_codes`); n != 0 {
		t.Errorf("HEAD issued %d codes", n)
	}
}

// Pending entries don't keep the raw request alive (PRD §6 caps): the
// strings url.ParseQuery returns point into the query, so add copies them.
func TestPendingCopiesStrings(t *testing.T) {
	raw := params().Encode() + "&pad=" + strings.Repeat("x", 1<<20)
	q, err := url.ParseQuery(raw)
	if err != nil {
		t.Fatal(err)
	}
	req := authRequest{
		ClientID: q.Get("client_id"), State: q.Get("state"), Nonce: q.Get("nonce"),
		CodeChallenge: q.Get("code_challenge"), RedirectURI: q.Get("pad")[:10], HintSub: q.Get("pad")[:5],
	}
	lo := uintptr(unsafe.Pointer(unsafe.StringData(raw)))
	hi := lo + uintptr(len(raw))
	inRaw := func(s string) bool {
		p := uintptr(unsafe.Pointer(unsafe.StringData(s)))
		return p >= lo && p < hi
	}
	if !inRaw(req.ClientID) {
		t.Skip("url.ParseQuery copies values now; nothing to check")
	}
	p := newPendingStore(func() time.Time { return t0 })
	got, _ := p.take(p.add(req, anyBrowser), anyBrowser)
	for name, s := range map[string]string{
		"client_id": got.ClientID, "redirect_uri": got.RedirectURI, "state": got.State,
		"nonce": got.Nonce, "code_challenge": got.CodeChallenge, "hint sub": got.HintSub,
	} {
		if inRaw(s) {
			t.Errorf("%s points into the raw query", name)
		}
	}
	if got.ClientID != "app" || got.State != "st-123" || got.CodeChallenge != challenge {
		t.Errorf("copied values differ: %+v", got)
	}
}

// A flood of /authorize requests without a session stays within the cap.
func TestAuthorizeFlood(t *testing.T) {
	e := newAuthEnv(t)
	for range MaxPending + 10 {
		w := httptest.NewRecorder()
		e.op.Authorize(w, httptest.NewRequest(http.MethodGet, "/authorize?"+params().Encode(), nil))
	}
	if n := e.op.pending.len(); n != MaxPending {
		t.Errorf("pending = %d, want %d", n, MaxPending)
	}
}
