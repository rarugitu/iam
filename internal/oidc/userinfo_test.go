package oidc

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"testing"
	"time"
	"uuid"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// tokens runs the code flow for sub (signed in) and returns the
// token response.
func (e *authEnv) tokens(sub string) tokenResponse {
	e.t.Helper()
	if _, ok := e.sessions[sub]; !ok {
		e.signIn(sub)
	}
	return e.tokenOK(e.postToken(tokenForm(e.issueCode(sub, nil))))
}

// accessClaims are the claims iam puts in an access token for sub on
// client app at e.now.
func (e *authEnv) accessClaims(sub string) accessTokenClaims {
	return accessTokenClaims{
		Issuer: issuer, Subject: sub, Audience: "app", ClientID: "app",
		Expiry: e.now.Add(TokenTTL).Unix(), IssuedAt: e.now.Unix(), JTI: uuid.NewV7().String(),
		Scope: "openid", PreferredUsername: "alice", Roles: []string{},
	}
}

// signWith signs claims with the active key, as iam does, and header typ.
func (e *authEnv) signWith(claims any, typ string) string {
	e.t.Helper()
	tok, err := signJWT(e.activeKey(), e.activeKid(), typ, claims)
	if err != nil {
		e.t.Fatal(err)
	}
	return tok
}

func (e *authEnv) activeKey() *rsa.PrivateKey {
	e.t.Helper()
	var key *rsa.PrivateKey
	if err := e.s.Read(e.t.Context(), func(tx *sql.Tx) error {
		s, err := e.k.Active(e.t.Context(), tx, e.now)
		key = s.Key
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
	return key
}

// userinfoGet calls GET /userinfo with token in the Authorization header.
func (e *authEnv) userinfoGet(token string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
	r.Header.Set("Authorization", "Bearer "+token)
	return e.userinfo(r)
}

func (e *authEnv) userinfo(r *http.Request) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	e.op.UserInfo(w, r)
	if got := w.Header().Get("Cache-Control"); got != "no-store" {
		e.t.Errorf("Cache-Control = %q, want no-store (PRD §6)", got)
	}
	return w
}

// userinfoOK checks a 200 userinfo response and returns its body, which
// must have exactly sub, preferred_username and roles (PRD §5.5).
func userinfoOK(t testing.TB, w *httptest.ResponseRecorder) userinfoResponse {
	t.Helper()
	if w.Code != http.StatusOK {
		t.Fatalf("status %d, WWW-Authenticate %q, body %s", w.Code, w.Header().Get("WWW-Authenticate"), w.Body)
	}
	if got := w.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q", got)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(w.Body.Bytes(), &raw); err != nil {
		t.Fatal(err)
	}
	if names := claimNames(raw); !slices.Equal(names, []string{"preferred_username", "roles", "sub"}) {
		t.Errorf("claims %v, want exactly sub, preferred_username, roles", names)
	}
	var resp userinfoResponse
	dec := json.NewDecoder(bytes.NewReader(w.Body.Bytes()))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&resp); err != nil {
		t.Fatal(err)
	}
	return resp
}

// challenged checks an RFC 6750 §3 refusal: status and the error code in
// the challenge ("" for none), and no body content that could be HTML.
func challenged(t testing.TB, w *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if w.Code != status {
		t.Fatalf("status %d, want %d; body %s", w.Code, status, w.Body)
	}
	got := w.Header().Get("WWW-Authenticate")
	want := "Bearer"
	if code != "" {
		want = `Bearer error="` + code + `", error_description="`
	}
	if code == "" && got != want || code != "" && !strings.HasPrefix(got, want) {
		t.Errorf("WWW-Authenticate = %q, want %q…", got, want)
	}
	if w.Body.Len() != 0 {
		t.Errorf("body %q, want none", w.Body)
	}
}

// PRD §5.5, RFC 6750 §2.1, §2.2: the access token works in the header (GET
// and POST, any scheme case) and in a form-encoded POST body; the answer
// is sub, preferred_username and the user's current roles on the token's
// client only.
func TestUserInfo(t *testing.T) {
	e := newAuthEnv(t)
	e.grant(aliceSub, "app", "writer")
	e.grant(aliceSub, "other", "boss")
	resp := e.tokens(aliceSub)
	_, id := e.verified(resp.IDToken, "")
	cases := []struct {
		name string
		req  func() *http.Request
	}{
		{"GET header", func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
			r.Header.Set("Authorization", "Bearer "+resp.AccessToken)
			return r
		}},
		{"POST header", func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "/userinfo", nil)
			r.Header.Set("Authorization", "Bearer "+resp.AccessToken)
			return r
		}},
		{"scheme in lower case, extra space", func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "/userinfo", nil)
			r.Header.Set("Authorization", "bearer  "+resp.AccessToken)
			return r
		}},
		{"POST form body", func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "/userinfo", strings.NewReader(url.Values{"access_token": {resp.AccessToken}}.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			return r
		}},
		{"GET header, malformed unrelated query", func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "/userinfo?x=%zz", nil)
			r.Header.Set("Authorization", "Bearer "+resp.AccessToken)
			return r
		}},
		{"POST form body, unrelated Authorization scheme", func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "/userinfo", strings.NewReader(url.Values{"access_token": {resp.AccessToken}}.Encode()))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			r.Header.Set("Authorization", "Basic YXBwOg==")
			return r
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := userinfoOK(t, e.userinfo(c.req()))
			want := userinfoResponse{Subject: aliceSub, PreferredUsername: "alice", Roles: []string{"writer"}}
			if got.Subject != want.Subject || got.PreferredUsername != want.PreferredUsername || !slices.Equal(got.Roles, want.Roles) {
				t.Errorf("userinfo %+v, want %+v", got, want)
			}
			// OIDC Core §5.3.2: sub must match the ID token's.
			if sub := claim[string](t, id, "sub"); got.Subject != sub {
				t.Errorf("sub %q, ID token sub %q", got.Subject, sub)
			}
		})
	}

	t.Run("no roles is an empty array", func(t *testing.T) {
		w := e.userinfoGet(e.tokens(bobSub).AccessToken)
		userinfoOK(t, w)
		if !strings.Contains(w.Body.String(), `"roles":[]`) {
			t.Errorf("body %s, want roles []", w.Body)
		}
	})
	t.Run("roles are read now", func(t *testing.T) {
		e.grant(aliceSub, "app", "reader")
		got := userinfoOK(t, e.userinfoGet(resp.AccessToken))
		if !slices.Equal(got.Roles, []string{"reader", "writer"}) {
			t.Errorf("roles %v, want the grant made after the token", got.Roles)
		}
	})
	t.Run("valid until one second before exp", func(t *testing.T) {
		defer func(now time.Time) { e.now = now }(e.now)
		e.now = e.now.Add(TokenTTL - time.Second)
		userinfoOK(t, e.userinfoGet(resp.AccessToken))
	})
	if strings.Contains(e.logs.String(), resp.AccessToken) {
		t.Error("access token in the log")
	}
}

// PRD §5.5: a token signed by a key that has since retired still works
// while it is published and the token is unexpired; a key dropped by an
// emergency rotation kills its tokens at once.
func TestUserInfoKeyLifecycle(t *testing.T) {
	e := newAuthEnv(t)
	next := e.rotate(false)
	old := e.activeKid()
	// Just before the next key starts signing.
	e.now = e.now.Add(24*time.Hour - time.Minute)
	if e.activeKid() != old {
		t.Fatal("the next key signs too early")
	}
	tok := e.tokens(aliceSub).AccessToken
	e.now = e.now.Add(2 * time.Minute)
	if e.activeKid() != next.Kid {
		t.Fatal("the next key isn't active")
	}
	userinfoOK(t, e.userinfoGet(tok))

	e.rotate(true)
	challenged(t, e.userinfoGet(tok), http.StatusUnauthorized, "invalid_token")
}

// PRD §5.5, RFC 9068: anything but an unexpired access token iam signed
// for an existing app client and an active user is invalid_token (401).
func TestUserInfoInvalidToken(t *testing.T) {
	var e *authEnv // a fresh one per case
	otherKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	cases := []struct {
		name  string
		token func(at tokenResponse) string
	}{
		{"ID token", func(at tokenResponse) string { return at.IDToken }},
		{"expired", func(at tokenResponse) string { e.now = e.now.Add(TokenTTL); return at.AccessToken }},
		{"user disabled since", func(at tokenResponse) string {
			e.exec(`UPDATE users SET status = 'disabled' WHERE sub = ?`, aliceSub)
			return at.AccessToken
		}},
		{"user invited again", func(at tokenResponse) string {
			e.exec(`UPDATE users SET status = 'invited' WHERE sub = ?`, aliceSub)
			return at.AccessToken
		}},
		{"user deleted since", func(at tokenResponse) string {
			e.exec(`DELETE FROM users WHERE sub = ?`, aliceSub)
			return at.AccessToken
		}},
		{"client deleted since", func(at tokenResponse) string {
			e.exec(`DELETE FROM clients WHERE client_id = 'app'`)
			return at.AccessToken
		}},
		{"garbage", func(tokenResponse) string { return "not-a-jwt" }},
		{"truncated signature", func(at tokenResponse) string { return at.AccessToken[:len(at.AccessToken)-4] }},
		{"payload swapped", func(at tokenResponse) string {
			parts := strings.Split(at.AccessToken, ".")
			c := e.accessClaims(bobSub)
			parts[1] = b64([]byte(mustJSON(c)))
			return strings.Join(parts, ".")
		}},
		{"alg none", func(tokenResponse) string {
			h := b64([]byte(`{"alg":"none","typ":"at+jwt","kid":"` + e.activeKid() + `"}`))
			return h + "." + b64([]byte(mustJSON(e.accessClaims(aliceSub)))) + "."
		}},
		{"HS256 with the public key as secret", func(tokenResponse) string {
			signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.HS256, Key: []byte(e.activeKid())},
				(&jose.SignerOptions{}).WithType("at+jwt").WithHeader("kid", e.activeKid()))
			if err != nil {
				t.Fatal(err)
			}
			tok, err := jwt.Signed(signer).Claims(e.accessClaims(aliceSub)).Serialize()
			if err != nil {
				t.Fatal(err)
			}
			return tok
		}},
		{"another key, iam's kid", func(tokenResponse) string {
			tok, err := signJWT(otherKey, e.activeKid(), typAccessToken, e.accessClaims(aliceSub))
			if err != nil {
				t.Fatal(err)
			}
			return tok
		}},
		{"unknown kid", func(tokenResponse) string {
			tok, err := signJWT(e.activeKey(), "nope", typAccessToken, e.accessClaims(aliceSub))
			if err != nil {
				t.Fatal(err)
			}
			return tok
		}},
		{"typ JWT", func(tokenResponse) string { return e.signWith(e.accessClaims(aliceSub), "JWT") }},
		{"typ application/at+jwt", func(tokenResponse) string { return e.signWith(e.accessClaims(aliceSub), "application/at+jwt") }},
		{"no typ", func(tokenResponse) string { return e.signWith(e.accessClaims(aliceSub), "") }},
		{"wrong iss", func(tokenResponse) string {
			c := e.accessClaims(aliceSub)
			c.Issuer = "https://evil.example.com"
			return e.signWith(c, typAccessToken)
		}},
		{"iss with trailing slash", func(tokenResponse) string {
			c := e.accessClaims(aliceSub)
			c.Issuer = issuer + "/"
			return e.signWith(c, typAccessToken)
		}},
		{"aud other than client_id", func(tokenResponse) string {
			c := e.accessClaims(aliceSub)
			c.Audience = "other"
			return e.signWith(c, typAccessToken)
		}},
		{"aud iam", func(tokenResponse) string {
			c := e.accessClaims(aliceSub)
			c.Audience, c.ClientID = "iam", "iam"
			return e.signWith(c, typAccessToken)
		}},
		{"aud unknown client", func(tokenResponse) string {
			c := e.accessClaims(aliceSub)
			c.Audience, c.ClientID = "nope", "nope"
			return e.signWith(c, typAccessToken)
		}},
		{"aud empty", func(tokenResponse) string {
			c := e.accessClaims(aliceSub)
			c.Audience, c.ClientID = "", ""
			return e.signWith(c, typAccessToken)
		}},
		{"aud array", func(tokenResponse) string {
			c := map[string]any{"iss": issuer, "sub": aliceSub, "aud": []string{"app"}, "client_id": "app",
				"exp": e.now.Add(TokenTTL).Unix(), "iat": e.now.Unix()}
			return e.signWith(c, typAccessToken)
		}},
		{"no exp", func(tokenResponse) string {
			c := map[string]any{"iss": issuer, "sub": aliceSub, "aud": "app", "client_id": "app", "iat": e.now.Unix()}
			return e.signWith(c, typAccessToken)
		}},
		{"no sub", func(tokenResponse) string {
			c := e.accessClaims("")
			return e.signWith(c, typAccessToken)
		}},
		{"unknown sub", func(tokenResponse) string {
			return e.signWith(e.accessClaims(uuid.NewV7().String()), typAccessToken)
		}},
		{"disabled user's forged token", func(tokenResponse) string {
			return e.signWith(e.accessClaims(carolSub), typAccessToken)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e = newAuthEnv(t)
			tok := c.token(e.tokens(aliceSub))
			challenged(t, e.userinfoGet(tok), http.StatusUnauthorized, "invalid_token")
			if strings.Contains(e.logs.String(), tok) {
				t.Error("token in the log")
			}
		})
	}
}

// RFC 6750 §2, §3.1: a request without a bearer token gets a bare
// challenge (401, no error code); a malformed one gets invalid_request
// (400). The query string and cookies never carry the token (PRD §5.5).
func TestUserInfoRequest(t *testing.T) {
	e := newAuthEnv(t)
	tok := e.tokens(aliceSub).AccessToken
	form := func(v url.Values) *strings.Reader { return strings.NewReader(v.Encode()) }
	post := func(body *strings.Reader, auth ...string) *http.Request {
		r := httptest.NewRequest(http.MethodPost, "/userinfo", body)
		r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		for _, a := range auth {
			r.Header.Add("Authorization", a)
		}
		return r
	}
	get := func(target string, auth ...string) *http.Request {
		r := httptest.NewRequest(http.MethodGet, target, nil)
		for _, a := range auth {
			r.Header.Add("Authorization", a)
		}
		return r
	}
	cases := []struct {
		name   string
		req    func() *http.Request
		status int
		code   string
	}{
		{"nothing", func() *http.Request { return get("/userinfo") }, 401, ""},
		{"Basic scheme", func() *http.Request { return get("/userinfo", "Basic "+tok) }, 401, ""},
		{"no scheme", func() *http.Request { return get("/userinfo", tok) }, 401, ""},
		{"GET query string", func() *http.Request { return get("/userinfo?access_token=" + tok) }, 401, ""},
		{"POST query string", func() *http.Request {
			r := post(form(nil))
			r.URL.RawQuery = "access_token=" + tok
			return r
		}, 401, ""},
		{"GET with a form body", func() *http.Request {
			r := httptest.NewRequest(http.MethodGet, "/userinfo", form(url.Values{"access_token": {tok}}))
			r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
			return r
		}, 401, ""},
		{"POST JSON body", func() *http.Request {
			r := httptest.NewRequest(http.MethodPost, "/userinfo", strings.NewReader(mustJSON(map[string]string{"access_token": tok})))
			r.Header.Set("Content-Type", "application/json")
			return r
		}, 401, ""},
		{"cookie", func() *http.Request {
			r := get("/userinfo")
			r.AddCookie(&http.Cookie{Name: "access_token", Value: tok})
			return r
		}, 401, ""},
		{"empty Bearer", func() *http.Request { return get("/userinfo", "Bearer ") }, 400, "invalid_request"},
		{"bare Bearer", func() *http.Request { return get("/userinfo", "Bearer") }, 400, "invalid_request"},
		{"two Authorization headers", func() *http.Request { return get("/userinfo", "Bearer "+tok, "Bearer "+tok) }, 400, "invalid_request"},
		{"header and body", func() *http.Request {
			return post(form(url.Values{"access_token": {tok}}), "Bearer "+tok)
		}, 400, "invalid_request"},
		{"access_token twice", func() *http.Request {
			return post(form(url.Values{"access_token": {tok, tok}}))
		}, 400, "invalid_request"},
		{"empty access_token", func() *http.Request {
			return post(form(url.Values{"access_token": {""}}))
		}, 400, "invalid_request"},
		{"bad form encoding", func() *http.Request {
			return post(strings.NewReader("access_token=%zz"))
		}, 400, "invalid_request"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			challenged(t, e.userinfo(c.req()), c.status, c.code)
		})
	}
	if strings.Contains(e.logs.String(), tok) {
		t.Error("token in the log")
	}
}

// A failure reading the store is a 500 without details, not a 401 the app
// would treat as a sign-out.
func TestUserInfoStoreError(t *testing.T) {
	e := newAuthEnv(t)
	tok := e.tokens(aliceSub).AccessToken
	e.s.Close()
	w := e.userinfoGet(tok)
	if w.Code != http.StatusInternalServerError || strings.Contains(w.Body.String(), "sql") {
		t.Errorf("status %d, body %q", w.Code, w.Body)
	}
}
