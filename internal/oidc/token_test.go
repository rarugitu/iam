package oidc

import (
	"bytes"
	"database/sql"
	"encoding/json"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/keys"
	"github.com/rarugitu/iam/internal/rbac"
)

// verifier is the code verifier of challenge (RFC 7636 appendix B).
const verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"

// issueCode runs /authorize for sub (signed in) with params() edited by
// edit, and returns the code.
func (e *authEnv) issueCode(sub string, edit func(url.Values)) string {
	e.t.Helper()
	p := params()
	if edit != nil {
		edit(p)
	}
	loc := e.authorize(http.MethodGet, p, sub).Header().Get("Location")
	u, err := url.Parse(loc)
	if err != nil || u.Query().Get("code") == "" {
		e.t.Fatalf("Location = %q, want a code", loc)
	}
	return u.Query().Get("code")
}

// tokenForm is a valid token request for code issued with params().
func tokenForm(code string) url.Values {
	return url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {appCB},
		"client_id":     {"app"},
		"code_verifier": {verifier},
	}
}

// postToken posts form to /token, form-encoded.
func (e *authEnv) postToken(form url.Values) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(form.Encode()))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	w := httptest.NewRecorder()
	e.op.Token(w, r)
	return w
}

// tokenOK checks a successful token response and returns its body.
func (e *authEnv) tokenOK(w *httptest.ResponseRecorder) tokenResponse {
	e.t.Helper()
	if w.Code != http.StatusOK {
		e.t.Fatalf("status %d, body %s", w.Code, w.Body)
	}
	checkTokenHeaders(e.t, w)
	var resp tokenResponse
	dec := json.NewDecoder(bytes.NewReader(w.Body.Bytes()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&resp); err != nil {
		e.t.Fatalf("body %s: %v", w.Body, err)
	}
	if resp.TokenType != "Bearer" || resp.ExpiresIn != 600 || resp.AccessToken == "" || resp.IDToken == "" {
		e.t.Errorf("response %+v", resp)
	}
	return resp
}

// tokenRefused checks an RFC 6749 §5.2 error response with code want.
func tokenRefused(t testing.TB, w *httptest.ResponseRecorder, want string) {
	t.Helper()
	if w.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400; body %s", w.Code, w.Body)
	}
	checkTokenHeaders(t, w)
	var body map[string]string
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if body["error"] != want || body["error_description"] == "" || len(body) != 2 {
		t.Errorf("body %v, want error %q", body, want)
	}
}

func checkTokenHeaders(t testing.TB, w *httptest.ResponseRecorder) {
	t.Helper()
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q, want no-store (PRD §6)", got)
	}
	if got := w.Header().Get("Pragma"); got != "no-cache" {
		t.Errorf("Pragma = %q, want no-cache (RFC 6749 §5.1)", got)
	}
	if got := w.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q", got)
	}
}

// verified checks tok's header (RS256, kid, typ) and signature against the
// published key kid names, and returns its claims as raw JSON values.
func (e *authEnv) verified(tok, typ string) (string, map[string]json.RawMessage) {
	e.t.Helper()
	parsed, err := jwt.ParseSigned(tok, []jose.SignatureAlgorithm{jose.RS256})
	if err != nil {
		e.t.Fatal(err)
	}
	h := parsed.Headers[0]
	if got, _ := h.ExtraHeaders[jose.HeaderType].(string); got != typ {
		e.t.Errorf("typ = %q, want %q", got, typ)
	}
	var infos []keys.Info
	if err := e.s.Read(e.t.Context(), func(tx *sql.Tx) error {
		infos, err = keys.List(e.t.Context(), tx, e.now)
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
	for _, k := range infos {
		if k.Kid == h.KeyID {
			var claims map[string]json.RawMessage
			if err := parsed.Claims(k.Public, &claims); err != nil {
				e.t.Fatal(err)
			}
			return h.KeyID, claims
		}
	}
	e.t.Fatalf("kid %q is not published", h.KeyID)
	return "", nil
}

// claimNames returns the sorted claim names.
func claimNames(c map[string]json.RawMessage) []string {
	return slices.Sorted(maps.Keys(c))
}

func claim[T any](t testing.TB, c map[string]json.RawMessage, name string) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(c[name], &v); err != nil {
		t.Fatalf("claim %s = %s: %v", name, c[name], err)
	}
	return v
}

func (e *authEnv) grant(sub, client, role string) {
	e.t.Helper()
	by := audit.Actor{ID: audit.ActorCLI}
	err := e.log.Write(e.t.Context(), e.s, func(tx *audit.Tx) error {
		if err := rbac.CreateRole(e.t.Context(), tx, by, client, role); err != nil && err != rbac.ErrExists {
			return err
		}
		return rbac.GrantRole(e.t.Context(), tx, by, sub, client, role)
	})
	if err != nil {
		e.t.Fatal(err)
	}
}

// PRD §5.4, §5.5: a valid exchange returns an RS256 ID token and an RFC
// 9068 access token with exactly the listed claims, this client's roles
// only, and the granted scope.
func TestTokenExchange(t *testing.T) {
	e := newAuthEnv(t)
	e.grant(aliceSub, "app", "writer")
	e.grant(aliceSub, "app", "reader")
	e.grant(aliceSub, "other", "boss")
	e.grant(bobSub, "other", "boss")
	e.signIn(aliceSub)
	e.signIn(bobSub)
	signedInAt := e.now.Unix()
	e.now = e.now.Add(time.Minute)
	kid := e.activeKid()

	cases := []struct {
		name  string
		sub   string
		edit  func(url.Values)
		form  func(url.Values)
		user  string
		roles []string
		scope string
		nonce string // "" means no nonce claim
	}{
		{"alice", aliceSub, nil, nil, "alice", []string{"reader", "writer"}, "openid", "n-456"},
		{"profile, no nonce", aliceSub, func(p url.Values) { p.Set("scope", "openid profile email"); p.Del("nonce") }, nil,
			"alice", []string{"reader", "writer"}, "openid profile", ""},
		{"bob has no roles on app", bobSub, nil, nil, "bob", []string{}, "openid", "n-456"},
		{"loopback with port", aliceSub, func(p url.Values) { p.Set("redirect_uri", "http://127.0.0.1:53187/cb") },
			func(f url.Values) { f.Set("redirect_uri", "http://127.0.0.1:53187/cb") }, "alice", []string{"reader", "writer"}, "openid", "n-456"},
		{"registered query kept", aliceSub, func(p url.Values) { p.Set("redirect_uri", appQueryCB) },
			func(f url.Values) { f.Set("redirect_uri", appQueryCB) }, "alice", []string{"reader", "writer"}, "openid", "n-456"},
		{"other client", bobSub, func(p url.Values) { p.Set("client_id", "other"); p.Set("redirect_uri", otherCB) },
			func(f url.Values) { f.Set("client_id", "other"); f.Set("redirect_uri", otherCB) }, "bob", []string{"boss"}, "openid", "n-456"},
	}
	jtis := map[string]bool{}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code := e.issueCode(c.sub, c.edit)
			form := tokenForm(code)
			if c.form != nil {
				c.form(form)
			}
			resp := e.tokenOK(e.postToken(form))
			if resp.Scope != c.scope {
				t.Errorf("scope = %q, want %q", resp.Scope, c.scope)
			}
			aud := form.Get("client_id")
			iat, exp := e.now.Unix(), e.now.Add(10*time.Minute).Unix()

			gotKid, id := e.verified(resp.IDToken, "")
			if gotKid != kid {
				t.Errorf("ID token kid = %q, want the active %q", gotKid, kid)
			}
			want := []string{"aud", "auth_time", "exp", "iat", "iss", "preferred_username", "roles", "sub"}
			if c.nonce != "" {
				want = append(want, "nonce")
				sort.Strings(want)
			}
			if got := claimNames(id); !slices.Equal(got, want) {
				t.Errorf("ID token claims %v, want %v", got, want)
			}
			if claim[string](t, id, "iss") != issuer || claim[string](t, id, "sub") != c.sub ||
				claim[string](t, id, "aud") != aud || claim[int64](t, id, "iat") != iat ||
				claim[int64](t, id, "exp") != exp || claim[int64](t, id, "auth_time") != signedInAt ||
				claim[string](t, id, "preferred_username") != c.user ||
				!slices.Equal(claim[[]string](t, id, "roles"), c.roles) {
				t.Errorf("ID token claims %s", mustJSON(id))
			}
			if c.nonce != "" && claim[string](t, id, "nonce") != c.nonce {
				t.Errorf("nonce = %s", id["nonce"])
			}
			if string(id["roles"]) == "null" {
				t.Error("roles is null, want an array")
			}

			gotKid, at := e.verified(resp.AccessToken, "at+jwt")
			if gotKid != kid {
				t.Errorf("access token kid = %q", gotKid)
			}
			want = []string{"aud", "client_id", "exp", "iat", "iss", "jti", "preferred_username", "roles", "scope", "sub"}
			if got := claimNames(at); !slices.Equal(got, want) {
				t.Errorf("access token claims %v, want %v", got, want)
			}
			if claim[string](t, at, "iss") != issuer || claim[string](t, at, "sub") != c.sub ||
				claim[string](t, at, "aud") != aud || claim[string](t, at, "client_id") != aud ||
				claim[int64](t, at, "iat") != iat || claim[int64](t, at, "exp") != exp ||
				claim[string](t, at, "scope") != c.scope || claim[string](t, at, "preferred_username") != c.user ||
				!slices.Equal(claim[[]string](t, at, "roles"), c.roles) {
				t.Errorf("access token claims %s", mustJSON(at))
			}
			jti := claim[string](t, at, "jti")
			if jti == "" || jtis[jti] {
				t.Errorf("jti %q empty or reused", jti)
			}
			jtis[jti] = true

			// The access token is never taken for an ID token.
			if h, err := e.op.verifyIDToken(t.Context(), resp.IDToken); err != nil || h.Sub != c.sub || h.ClientID != aud || !slices.Equal(h.Audience, []string{aud}) {
				t.Errorf("verifyIDToken(ID token) = %+v, %v", h, err)
			}
			if _, err := e.op.verifyIDToken(t.Context(), resp.AccessToken); err == nil {
				t.Error("verifyIDToken accepted an access token")
			}
			// PRD §6: codes and tokens never reach the log.
			for _, s := range []string{code, resp.IDToken, resp.AccessToken} {
				if strings.Contains(e.logs.String(), s) {
					t.Error("a code or token is in the log")
				}
			}
		})
	}
	if n := e.count(`SELECT count(*) FROM auth_codes`); n != 0 {
		t.Errorf("%d codes left after the exchanges", n)
	}
}

func mustJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

// PRD §5.4, §5.5, RFC 6749 §4.1.3, §5.2, RFC 7636 §4.6: every bad request
// is refused. Grant mismatches consume the code, so a retry with the
// right values fails too; malformed requests leave it.
func TestTokenRefused(t *testing.T) {
	var e *authEnv // a fresh one per case
	cases := []struct {
		name     string
		before   func(code string) // runs after the code is issued
		form     func(url.Values)
		want     string
		consumed bool
	}{
		{"unknown code", nil, func(f url.Values) { f.Set("code", strings.Repeat("A", 43)) }, "invalid_grant", false},
		{"garbage code", nil, func(f url.Values) { f.Set("code", "not a code") }, "invalid_grant", false},
		{"code padded", nil, func(f url.Values) { f.Set("code", f.Get("code")+"=") }, "invalid_grant", false},
		{"reused code", func(code string) { e.tokenOK(e.postToken(tokenForm(code))) }, nil, "invalid_grant", true},
		{"expired code", func(string) { e.now = e.now.Add(CodeTTL) }, nil, "invalid_grant", true},
		{"wrong verifier", nil, func(f url.Values) { f.Set("code_verifier", strings.Repeat("x", 43)) }, "invalid_grant", true},
		{"plain: the challenge as verifier", nil, func(f url.Values) { f.Set("code_verifier", challenge) }, "invalid_grant", true},
		{"verifier near miss", nil, func(f url.Values) { f.Set("code_verifier", verifier[:42]+"l") }, "invalid_grant", true},
		{"another client", nil, func(f url.Values) { f.Set("client_id", "other"); f.Set("redirect_uri", otherCB) }, "invalid_grant", true},
		{"unknown client", nil, func(f url.Values) { f.Set("client_id", "nope") }, "invalid_grant", true},
		{"iam client", nil, func(f url.Values) { f.Set("client_id", "iam") }, "invalid_grant", true},
		{"client_id case", nil, func(f url.Values) { f.Set("client_id", "App") }, "invalid_grant", true},
		{"redirect_uri trailing slash", nil, func(f url.Values) { f.Set("redirect_uri", appCB+"/") }, "invalid_grant", true},
		{"redirect_uri other registered", nil, func(f url.Values) { f.Set("redirect_uri", appQueryCB) }, "invalid_grant", true},
		{"redirect_uri loopback", nil, func(f url.Values) { f.Set("redirect_uri", loopbackCB) }, "invalid_grant", true},
		{"user disabled since", func(string) { e.exec(`UPDATE users SET status = 'disabled' WHERE sub = ?`, aliceSub) }, nil, "invalid_grant", true},
		{"user invited again", func(string) { e.exec(`UPDATE users SET status = 'invited' WHERE sub = ?`, aliceSub) }, nil, "invalid_grant", true},
		{"user deleted since", func(string) { e.exec(`DELETE FROM users WHERE sub = ?`, aliceSub) }, nil, "invalid_grant", true},
		{"client deleted since", func(string) { e.exec(`DELETE FROM clients WHERE client_id = 'app'`) }, nil, "invalid_grant", true},
		{"no grant_type", nil, func(f url.Values) { f.Del("grant_type") }, "invalid_request", false},
		{"refresh_token grant", nil, func(f url.Values) { f.Set("grant_type", "refresh_token") }, "unsupported_grant_type", false},
		{"client_credentials grant", nil, func(f url.Values) { f.Set("grant_type", "client_credentials") }, "unsupported_grant_type", false},
		{"no code", nil, func(f url.Values) { f.Del("code") }, "invalid_request", false},
		{"no redirect_uri", nil, func(f url.Values) { f.Del("redirect_uri") }, "invalid_request", false},
		{"no client_id", nil, func(f url.Values) { f.Del("client_id") }, "invalid_request", false},
		{"no code_verifier", nil, func(f url.Values) { f.Del("code_verifier") }, "invalid_request", false},
		{"empty code_verifier", nil, func(f url.Values) { f.Set("code_verifier", "") }, "invalid_request", false},
		{"verifier too short", nil, func(f url.Values) { f.Set("code_verifier", verifier[:42]) }, "invalid_request", false},
		{"verifier too long", nil, func(f url.Values) { f.Set("code_verifier", strings.Repeat("a", 129)) }, "invalid_request", false},
		{"verifier bad character", nil, func(f url.Values) { f.Set("code_verifier", verifier[:42]+"+") }, "invalid_request", false},
		{"repeated code", nil, func(f url.Values) { f.Add("code", f.Get("code")) }, "invalid_request", false},
		{"repeated client_id", nil, func(f url.Values) { f.Add("client_id", "other") }, "invalid_request", false},
		{"repeated verifier", nil, func(f url.Values) { f.Add("code_verifier", verifier) }, "invalid_request", false},
		{"repeated grant_type", nil, func(f url.Values) { f.Add("grant_type", "authorization_code") }, "invalid_request", false},
		{"repeated redirect_uri", nil, func(f url.Values) { f.Add("redirect_uri", appCB) }, "invalid_request", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e = newAuthEnv(t)
			e.signIn(aliceSub)
			code := e.issueCode(aliceSub, nil)
			if c.before != nil {
				c.before(code)
			}
			form := tokenForm(code)
			if c.form != nil {
				c.form(form)
			}
			tokenRefused(t, e.postToken(form), c.want)
			if _, left := e.code(code); left == c.consumed {
				t.Errorf("code left = %v, want consumed = %v", left, c.consumed)
			}
			if strings.Contains(e.logs.String(), code) {
				t.Error("code in the log")
			}
		})
	}
}

// RFC 6749 §4.1.3: the parameters come in a form-encoded body; the query
// string and other bodies don't count.
func TestTokenBody(t *testing.T) {
	e := newAuthEnv(t)
	e.signIn(aliceSub)
	cases := []struct {
		name string
		req  func(form url.Values) *http.Request
	}{
		{"query string", func(f url.Values) *http.Request {
			r := httptest.NewRequest(http.MethodPost, "/token?"+f.Encode(), nil)
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			return r
		}},
		{"json body", func(f url.Values) *http.Request {
			m := map[string]string{}
			for k := range f {
				m[k] = f.Get(k)
			}
			r := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(mustJSON(m)))
			r.Header.Set("Content-Type", "application/json")
			return r
		}},
		{"no content type", func(f url.Values) *http.Request {
			return httptest.NewRequest(http.MethodPost, "/token", strings.NewReader(f.Encode()))
		}},
		{"bad encoding", func(url.Values) *http.Request {
			r := httptest.NewRequest(http.MethodPost, "/token", strings.NewReader("code=%zz"))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			return r
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			code := e.issueCode(aliceSub, nil)
			w := httptest.NewRecorder()
			e.op.Token(w, c.req(tokenForm(code)))
			tokenRefused(t, w, "invalid_request")
			if _, left := e.code(code); !left {
				t.Error("code consumed by a malformed request")
			}
		})
	}
}

// PRD §5.5: a code lives 60 s (valid one second before), and is single
// use even when two exchanges race.
func TestTokenCodeLifetime(t *testing.T) {
	e := newAuthEnv(t)
	e.signIn(aliceSub)
	code := e.issueCode(aliceSub, nil)
	e.now = e.now.Add(CodeTTL - time.Second)
	e.tokenOK(e.postToken(tokenForm(code)))

	code = e.issueCode(aliceSub, nil)
	const n = 20
	var wg sync.WaitGroup
	statuses := make([]int, n)
	for i := range n {
		wg.Go(func() { statuses[i] = e.postToken(tokenForm(code)).Code })
	}
	wg.Wait()
	ok := 0
	for _, s := range statuses {
		switch s {
		case http.StatusOK:
			ok++
		case http.StatusBadRequest:
		default:
			t.Errorf("status %d", s)
		}
	}
	if ok != 1 {
		t.Errorf("%d of %d racing exchanges succeeded, want 1", ok, n)
	}
}

// PRD §5.5: roles are read at the exchange, so a grant or revoke applies
// from the next token; a rotation applies without a restart.
func TestTokenReadsCurrentState(t *testing.T) {
	e := newAuthEnv(t)
	e.signIn(aliceSub)
	code := e.issueCode(aliceSub, nil)
	e.grant(aliceSub, "app", "editor")
	resp := e.tokenOK(e.postToken(tokenForm(code)))
	if _, id := e.verified(resp.IDToken, ""); !slices.Equal(claim[[]string](t, id, "roles"), []string{"editor"}) {
		t.Errorf("roles = %s, want the role granted after the code", id["roles"])
	}

	old := e.activeKid()
	info := e.rotate(true) // emergency: the new key signs at once
	if info.Kid == old {
		t.Fatal("rotation kept the kid")
	}
	resp = e.tokenOK(e.postToken(tokenForm(e.issueCode(aliceSub, nil))))
	for _, tok := range []string{resp.IDToken, resp.AccessToken} {
		typ := ""
		if tok == resp.AccessToken {
			typ = "at+jwt"
		}
		if kid, _ := e.verified(tok, typ); kid != info.Kid {
			t.Errorf("kid = %q, want the new key %q", kid, info.Kid)
		}
	}
}

// A failure inside the exchange (here: no key to sign with) rolls the
// delete back, so the app can retry the code; nothing leaks in the body.
func TestTokenInternalErrorKeepsCode(t *testing.T) {
	e := newAuthEnv(t)
	e.signIn(aliceSub)
	code := e.issueCode(aliceSub, nil)
	e.exec(`DELETE FROM signing_keys`)
	w := e.postToken(tokenForm(code))
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "key") {
		t.Errorf("status %d, body %q", w.Code, w.Body)
	}
	if _, left := e.code(code); !left {
		t.Error("code consumed by a failed exchange")
	}
	e.maintain()
	e.tokenOK(e.postToken(tokenForm(code)))
}

// BenchmarkTokenExchange measures full exchanges (real SQLite, PKCE,
// RS256 signing of both tokens) and reports p95 (PRD §9: < 50 ms on 2
// vCPU; run with GOMAXPROCS=2, see the iam-release skill).
func BenchmarkTokenExchange(b *testing.B) {
	e := newAuthEnv(b)
	e.grant(aliceSub, "app", "reader")
	e.signIn(aliceSub)
	codes := make([]string, b.N)
	for i := range codes {
		codes[i] = e.issueCode(aliceSub, nil)
	}
	durations := make([]time.Duration, b.N)
	b.ResetTimer()
	for i := range b.N {
		start := time.Now()
		w := e.postToken(tokenForm(codes[i]))
		durations[i] = time.Since(start)
		if w.Code != http.StatusOK {
			b.Fatalf("status %d: %s", w.Code, w.Body)
		}
	}
	b.StopTimer()
	slices.Sort(durations)
	p95 := durations[(len(durations)*95+99)/100-1]
	b.ReportMetric(float64(p95.Microseconds())/1000, "p95-ms")
}
