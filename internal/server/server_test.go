package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/rarugitu/iam/internal/api"
	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/authn"
	"github.com/rarugitu/iam/internal/keys"
	"github.com/rarugitu/iam/internal/oidc"
	"github.com/rarugitu/iam/internal/session"
	"github.com/rarugitu/iam/internal/store"
)

func testLogger(t *testing.T) *slog.Logger {
	return slog.New(slog.NewJSONHandler(t.Output(), nil))
}

func openStore(t *testing.T, path string) *store.Store {
	t.Helper()
	s, err := store.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// testRoutes is routes over s with a test API (fixed master key).
func testRoutes(t *testing.T, s *store.Store) http.Handler {
	t.Helper()
	logger := testLogger(t)
	log, err := audit.New(make([]byte, 32), logger, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	c, err := authn.NewCeremonies("https://iam.example.com", time.Now, logger)
	if err != nil {
		t.Fatal(err)
	}
	k, err := keys.New(make([]byte, 32))
	if err != nil {
		t.Fatal(err)
	}
	// The first signing key, as `iam serve` creates it at start. On a
	// database that has one already this writes nothing.
	if err := log.Write(t.Context(), s, func(tx *audit.Tx) error { return k.Maintain(t.Context(), tx, time.Now()) }); err != nil {
		t.Fatal(err)
	}
	op, err := oidc.New("https://iam.example.com", s, k, log, logger, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return routes(s, k, logger, api.New("https://iam.example.com", s, log, c, logger, time.Now, api.Pending{Resume: op.Resume, Hold: op.Hold, Continue: op.Continue, LoginInfo: op.LoginInfo}, op.PostLogoutRedirect), op, testDist)
}

func testHandler(t *testing.T) http.Handler {
	return testRoutes(t, openStore(t, filepath.Join(t.TempDir(), "iam.db")))
}

func do(h http.Handler, method, target string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, nil)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

// Every response, including errors and unknown paths, carries the PRD §6
// headers.
func TestSecurityHeaders(t *testing.T) {
	h := testHandler(t)
	want := map[string]string{
		"Content-Security-Policy":   "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
		"Strict-Transport-Security": "max-age=63072000",
		"Referrer-Policy":           "no-referrer",
		"X-Content-Type-Options":    "nosniff",
	}
	cases := []struct {
		method, target string
		hdr            map[string]string
		status         int
	}{
		{"GET", "/healthz", nil, 200},
		{"GET", "/readyz", nil, 200},
		{"GET", "/login", nil, 200},
		{"GET", "/assets/nope.js", nil, 404},
		{"GET", "/token", nil, 404},
		{"POST", "/nope", nil, 405},
		{"POST", "/healthz", nil, 405},
		{"GET", "/api/nope", nil, 404},
		{"POST", "/api/nope", map[string]string{"Sec-Fetch-Site": "cross-site"}, 403},
	}
	for _, c := range cases {
		t.Run(c.method+" "+c.target, func(t *testing.T) {
			w := do(h, c.method, c.target, c.hdr)
			if w.Code != c.status {
				t.Fatalf("status = %d, want %d", w.Code, c.status)
			}
			for k, v := range want {
				if got := w.Header().Get(k); got != v {
					t.Errorf("%s = %q, want %q", k, got, v)
				}
			}
		})
	}
}

func TestCSPHasNoInlineOrEval(t *testing.T) {
	for _, bad := range []string{"unsafe-inline", "unsafe-eval", "*", "data:", "http:"} {
		if strings.Contains(contentSecurityPolicy, bad) {
			t.Errorf("CSP contains %q", bad)
		}
	}
}

// /api/* is wrapped in http.CrossOriginProtection (PRD §6): state-changing
// requests from another origin, including a same-site sibling such as an
// app on the same registrable domain, are refused before any handler runs.
func TestAPICrossOrigin(t *testing.T) {
	h := testHandler(t)
	cases := []struct {
		name   string
		method string
		hdr    map[string]string
		status int
	}{
		{"cross-site POST", "POST", map[string]string{"Sec-Fetch-Site": "cross-site"}, 403},
		{"same-site POST", "POST", map[string]string{"Sec-Fetch-Site": "same-site"}, 403},
		{"cross-site DELETE", "DELETE", map[string]string{"Sec-Fetch-Site": "cross-site"}, 403},
		{"cross-site PUT", "PUT", map[string]string{"Sec-Fetch-Site": "cross-site"}, 403},
		{"Origin mismatch, no Fetch Metadata", "POST", map[string]string{"Origin": "https://evil.example"}, 403},
		// Allowed through to the API mux, which has no /api/users: 404.
		{"same-origin POST", "POST", map[string]string{"Sec-Fetch-Site": "same-origin"}, 404},
		{"Origin matches Host", "POST", map[string]string{"Origin": "https://example.com"}, 404},
		{"no browser headers (curl)", "POST", nil, 404},
		{"cross-site GET is safe", "GET", map[string]string{"Sec-Fetch-Site": "cross-site"}, 404},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			// httptest requests have Host example.com.
			w := do(h, c.method, "https://example.com/api/users", c.hdr)
			if w.Code != c.status {
				t.Fatalf("status = %d, want %d", w.Code, c.status)
			}
		})
	}
}

// The enrollment and login routes (PRD §5.2) are registered under /api/,
// so they are POST-only, no-store and refuse cross-origin requests.
func TestPasskeyRoutes(t *testing.T) {
	h := testHandler(t)
	// The status shows the request reached the handler: an empty body isn't
	// application/json, and login/begin ignores the body.
	for path, status := range map[string]int{
		"/api/enroll/begin":  http.StatusUnsupportedMediaType,
		"/api/enroll/finish": http.StatusUnsupportedMediaType,
		"/api/login/begin":   http.StatusOK,
		"/api/login/finish":  http.StatusUnsupportedMediaType,
		"/api/logout":        http.StatusUnsupportedMediaType,
	} {
		t.Run(path, func(t *testing.T) {
			w := do(h, "POST", "https://example.com"+path, map[string]string{"Sec-Fetch-Site": "same-origin"})
			if w.Code != status || w.Header().Get("Cache-Control") != "no-store" {
				t.Errorf("same-origin POST: %d, Cache-Control %q", w.Code, w.Header().Get("Cache-Control"))
			}
			if w := do(h, "POST", "https://example.com"+path, map[string]string{"Sec-Fetch-Site": "cross-site"}); w.Code != http.StatusForbidden {
				t.Errorf("cross-site POST: %d, want 403", w.Code)
			}
			if w := do(h, "GET", path, nil); w.Code != http.StatusMethodNotAllowed {
				t.Errorf("GET: %d, want 405", w.Code)
			}
		})
	}
}

// Every admin route (PRD §5.6, §5.7) is registered, guarded (401 without a
// session, the guard's JSON error rather than a mux 404/405), no-store,
// and refuses cross-site requests.
func TestAdminRoutes(t *testing.T) {
	h := testHandler(t)
	const sub = "/api/admin/users/0193a1b2-0000-7000-8000-000000000001"
	for _, route := range []string{
		"GET /api/admin/users",
		"POST /api/admin/users",
		"GET " + sub,
		"DELETE " + sub,
		"PUT " + sub + "/description",
		"POST " + sub + "/disable",
		"POST " + sub + "/enable",
		"POST " + sub + "/link",
		"DELETE " + sub + "/passkeys/1",
		"DELETE " + sub + "/sessions",
		"PUT " + sub + "/roles/app/viewer",
		"DELETE " + sub + "/roles/app/viewer",
		"GET /api/admin/clients",
		"POST /api/admin/clients",
		"DELETE /api/admin/clients/app",
		"POST /api/admin/clients/app/redirect_uris",
		"DELETE /api/admin/clients/app/redirect_uris?uri=https%3A%2F%2Fa.example%2Fcb",
		"POST /api/admin/clients/app/post_logout_redirect_uris",
		"DELETE /api/admin/clients/app/post_logout_redirect_uris?uri=https%3A%2F%2Fa.example%2Fbye",
		"POST /api/admin/clients/app/roles",
		"PUT /api/admin/clients/app/roles/viewer",
		"DELETE /api/admin/clients/app/roles/viewer",
		"GET /api/admin/audit",
		"GET /api/admin/audit/verification",
	} {
		t.Run(route, func(t *testing.T) {
			method, path, _ := strings.Cut(route, " ")
			w := do(h, method, "https://example.com"+path, map[string]string{"Sec-Fetch-Site": "same-origin"})
			if w.Code != http.StatusUnauthorized || w.Header().Get("Cache-Control") != "no-store" ||
				!strings.Contains(w.Body.String(), `"error"`) {
				t.Errorf("without a session: %d %q, Cache-Control %q", w.Code, w.Body, w.Header().Get("Cache-Control"))
			}
			if method != "GET" {
				if w := do(h, method, "https://example.com"+path, map[string]string{"Sec-Fetch-Site": "cross-site"}); w.Code != http.StatusForbidden {
					t.Errorf("cross-site: %d, want 403", w.Code)
				}
			}
		})
	}
}

// Every My passkeys route (PRD §5.2, §5.7) is registered, needs a session
// (401 with the guard's JSON error, not a mux 404/405), is no-store and
// refuses cross-site requests.
func TestMyPasskeysRoutes(t *testing.T) {
	h := testHandler(t)
	for _, route := range []string{
		"GET /api/me",
		"GET /api/passkeys",
		"POST /api/passkeys/begin",
		"POST /api/passkeys/finish",
		"PUT /api/passkeys/1",
		"DELETE /api/passkeys/1",
	} {
		t.Run(route, func(t *testing.T) {
			method, path, _ := strings.Cut(route, " ")
			w := do(h, method, "https://example.com"+path, map[string]string{"Sec-Fetch-Site": "same-origin"})
			if w.Code != http.StatusUnauthorized || w.Header().Get("Cache-Control") != "no-store" ||
				!strings.Contains(w.Body.String(), `"error"`) {
				t.Errorf("without a session: %d %q, Cache-Control %q", w.Code, w.Body, w.Header().Get("Cache-Control"))
			}
			if method != "GET" {
				if w := do(h, method, "https://example.com"+path, map[string]string{"Sec-Fetch-Site": "cross-site"}); w.Code != http.StatusForbidden {
					t.Errorf("cross-site: %d, want 403", w.Code)
				}
			}
		})
	}
}

// GET /api/me (NAV §5.3) is read-only: other methods are refused before
// any handler runs.
func TestMeRouteMethods(t *testing.T) {
	h := testHandler(t)
	for _, method := range []string{"POST", "PUT", "DELETE"} {
		w := do(h, method, "https://example.com/api/me", map[string]string{"Sec-Fetch-Site": "same-origin"})
		if w.Code != http.StatusMethodNotAllowed || w.Header().Get("Allow") == "" {
			t.Errorf("%s /api/me: %d, Allow %q, want 405", method, w.Code, w.Header().Get("Allow"))
		}
	}
}

// GET /api/me answers through the mux for a signed-in user (NAV §5.3).
func TestMeRouteWiring(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	h := testRoutes(t, s)
	const sub = "0193a1b2-0000-7000-8000-000000000002"
	now := time.Now()
	var cookie string
	if err := s.Write(t.Context(), func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(t.Context(), `INSERT INTO users (sub, username, status) VALUES (?, 'alice', 'active')`, sub); err != nil {
			return err
		}
		var err error
		cookie, err = session.Create(t.Context(), tx, now, sub)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest("GET", "https://iam.example.com/api/me", nil)
	r.Header.Set("Sec-Fetch-Site", "same-origin")
	r.AddCookie(&http.Cookie{Name: session.CookieName, Value: cookie})
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	want := fmt.Sprintf(`{"username":"alice","admin":false,"session_ends_at":%d}`, now.Add(session.AbsoluteTimeout).Unix())
	if w.Code != http.StatusOK || strings.TrimSpace(w.Body.String()) != want || w.Header().Get("Cache-Control") != "no-store" {
		t.Errorf("GET /api/me: %d %s (Cache-Control %q), want 200 %s", w.Code, w.Body, w.Header().Get("Cache-Control"), want)
	}
}

// The client and role routes pass the right path values ({sub}, {client},
// {role}) and query (uri) to their handlers: a full round trip through the
// mux as a signed-in admin.
func TestAdminClientRoutesWiring(t *testing.T) {
	s := openStore(t, filepath.Join(t.TempDir(), "iam.db"))
	h := testRoutes(t, s)
	const sub = "0193a1b2-0000-7000-8000-000000000001"
	var cookie string
	if err := s.Write(t.Context(), func(tx *sql.Tx) error {
		for _, q := range []string{
			`INSERT INTO users (sub, username, status) VALUES ('` + sub + `', 'root', 'active')`,
			`INSERT INTO user_roles (user_sub, role_id) SELECT '` + sub + `', id FROM roles WHERE client_id = 'iam'`,
		} {
			if _, err := tx.ExecContext(t.Context(), q); err != nil {
				return err
			}
		}
		var err error
		cookie, err = session.Create(t.Context(), tx, time.Now(), sub)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	send := func(method, path, body string) *httptest.ResponseRecorder {
		t.Helper()
		r := httptest.NewRequest(method, "https://iam.example.com"+path, strings.NewReader(body))
		r.Header.Set("Sec-Fetch-Site", "same-origin")
		if body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		r.AddCookie(&http.Cookie{Name: session.CookieName, Value: cookie})
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		return w
	}
	rows := func(q string) string {
		t.Helper()
		var out string
		if err := s.Read(t.Context(), func(tx *sql.Tx) error {
			return tx.QueryRowContext(t.Context(), `SELECT coalesce(group_concat(x, ' '), '') FROM (`+q+`)`).Scan(&out)
		}); err != nil {
			t.Fatal(err)
		}
		return out
	}
	const state = `SELECT client_id AS x FROM clients WHERE client_id <> 'iam'
		UNION ALL SELECT client_id || ':' || kind || ':' || uri FROM redirect_uris
		UNION ALL SELECT client_id || ':' || name FROM roles WHERE client_id <> 'iam'
		UNION ALL SELECT r.client_id || ':' || r.name || ':' || ur.user_sub FROM user_roles ur JOIN roles r ON r.id = ur.role_id WHERE r.client_id <> 'iam'`
	for _, step := range []struct {
		method, path, body string
		status             int
		state              string
	}{
		{"POST", "/api/admin/clients", `{"client_id":"app"}`, 201, "app"},
		{"POST", "/api/admin/clients/app/redirect_uris", `{"uri":"https://a.example/cb"}`, 204,
			"app app:login:https://a.example/cb"},
		{"POST", "/api/admin/clients/app/post_logout_redirect_uris", `{"uri":"https://a.example/bye"}`, 204,
			"app app:login:https://a.example/cb app:post_logout:https://a.example/bye"},
		{"POST", "/api/admin/clients/app/roles", `{"name":"viewer"}`, 204,
			"app app:login:https://a.example/cb app:post_logout:https://a.example/bye app:viewer"},
		{"PUT", "/api/admin/clients/app/roles/viewer", `{"name":"reader"}`, 204,
			"app app:login:https://a.example/cb app:post_logout:https://a.example/bye app:reader"},
		{"PUT", "/api/admin/users/" + sub + "/roles/app/reader", "", 204,
			"app app:login:https://a.example/cb app:post_logout:https://a.example/bye app:reader app:reader:" + sub},
		{"DELETE", "/api/admin/users/" + sub + "/roles/app/reader", "", 204,
			"app app:login:https://a.example/cb app:post_logout:https://a.example/bye app:reader"},
		{"DELETE", "/api/admin/clients/app/redirect_uris?uri=https%3A%2F%2Fa.example%2Fbye", "", 404,
			"app app:login:https://a.example/cb app:post_logout:https://a.example/bye app:reader"},
		{"DELETE", "/api/admin/clients/app/redirect_uris?uri=https%3A%2F%2Fa.example%2Fcb", "", 204,
			"app app:post_logout:https://a.example/bye app:reader"},
		{"DELETE", "/api/admin/clients/app/post_logout_redirect_uris?uri=https%3A%2F%2Fa.example%2Fbye", "", 204,
			"app app:reader"},
		{"DELETE", "/api/admin/clients/app/roles/reader", "", 204, "app"},
		{"DELETE", "/api/admin/clients/app", "", 204, ""},
	} {
		w := send(step.method, step.path, step.body)
		if w.Code != step.status {
			t.Fatalf("%s %s: %d %s, want %d", step.method, step.path, w.Code, w.Body, step.status)
		}
		if got := rows(state); got != step.state {
			t.Fatalf("after %s %s: state %q, want %q", step.method, step.path, got, step.state)
		}
	}
	// The reads see the right objects too.
	send("POST", "/api/admin/clients", `{"client_id":"app"}`)
	send("POST", "/api/admin/clients/app/roles", `{"name":"viewer"}`)
	send("PUT", "/api/admin/users/"+sub+"/roles/app/viewer", "")
	if w := send("GET", "/api/admin/users/"+sub, ""); !strings.Contains(w.Body.String(),
		`"roles":[{"client_id":"app","role":"viewer"},{"client_id":"iam","role":"admin"}]`) {
		t.Errorf("user detail: %d %s", w.Code, w.Body)
	}
	if w := send("GET", "/api/admin/clients", ""); !strings.Contains(w.Body.String(),
		`{"client_id":"app","redirect_uris":[],"post_logout_redirect_uris":[],"roles":["viewer"]}`) {
		t.Errorf("client list: %d %s", w.Code, w.Body)
	}
}

// TestTokenRoute: POST /token is wired, answers any origin without
// credentials (PRD §5.4 CORS), is no-store (PRD §6) and answers RFC 6749
// JSON errors; other methods never reach the SPA's HTML.
func TestTokenRoute(t *testing.T) {
	h := testHandler(t)
	r := httptest.NewRequest("POST", "/token", strings.NewReader("grant_type=authorization_code&code=x"))
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	r.Header.Set("Origin", "https://app.example.com")
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusBadRequest || !strings.Contains(w.Body.String(), `"error":"invalid_request"`) {
		t.Errorf("POST /token: %d %s", w.Code, w.Body)
	}
	for name, want := range map[string]string{
		"Access-Control-Allow-Origin":      "*",
		"Access-Control-Allow-Credentials": "",
		"Cache-Control":                    "no-store",
		"Content-Type":                     "application/json",
		"X-Content-Type-Options":           "nosniff",
	} {
		if got := w.Header().Get(name); got != want {
			t.Errorf("POST /token: %s = %q, want %q", name, got, want)
		}
	}
	for _, method := range []string{"GET", "PUT", "DELETE"} {
		if w := do(h, method, "/token", nil); w.Code == http.StatusOK || strings.Contains(w.Body.String(), "<html") {
			t.Errorf("%s /token: %d %s", method, w.Code, w.Body)
		}
	}
}

// TestUserInfoRoute: GET and POST /userinfo are wired, answer any origin
// without credentials (PRD §5.4 CORS), are no-store (PRD §6) and refuse
// a missing token with an RFC 6750 challenge; the preflight a browser
// sends for the Authorization header is answered; other methods never
// reach the SPA's HTML.
// RP-initiated logout (PRD §5.3) is a bare redirect, without CORS, and
// reachable cross-site (it only ends a session for a matching hint).
func TestLogoutRoute(t *testing.T) {
	h := testHandler(t)
	cross := map[string]string{"Origin": "https://app.example.com", "Sec-Fetch-Site": "cross-site"}
	// A POST without the session cookie is repeated as a GET (Lax cookie).
	for method, want := range map[string]struct {
		status int
		loc    string
	}{"GET": {http.StatusFound, "/signed-out"}, "POST": {http.StatusSeeOther, "/logout"}} {
		w := do(h, method, "/logout?client_id=app", cross)
		if w.Code != want.status || w.Header().Get("Location") != want.loc || w.Body.Len() != 0 {
			t.Errorf("%s /logout: %d %q %q", method, w.Code, w.Header().Get("Location"), w.Body)
		}
		if got := w.Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Errorf("%s /logout has CORS %q", method, got)
		}
	}
}

func TestUserInfoRoute(t *testing.T) {
	h := testHandler(t)
	cross := map[string]string{"Origin": "https://app.example.com", "Sec-Fetch-Site": "cross-site"}
	for _, method := range []string{"GET", "POST"} {
		w := do(h, method, "/userinfo", cross)
		if w.Code != http.StatusUnauthorized || w.Header().Get("WWW-Authenticate") != "Bearer" {
			t.Errorf("%s /userinfo: %d, WWW-Authenticate %q", method, w.Code, w.Header().Get("WWW-Authenticate"))
		}
		for name, want := range map[string]string{
			"Access-Control-Allow-Origin":      "*",
			"Access-Control-Allow-Credentials": "",
			"Cache-Control":                    "no-store",
			"X-Content-Type-Options":           "nosniff",
		} {
			if got := w.Header().Get(name); got != want {
				t.Errorf("%s /userinfo: %s = %q, want %q", method, name, got, want)
			}
		}
	}

	pre := map[string]string{
		"Origin":                         "https://app.example.com",
		"Access-Control-Request-Method":  "GET",
		"Access-Control-Request-Headers": "authorization",
	}
	w := do(h, "OPTIONS", "/userinfo", pre)
	if w.Code != http.StatusNoContent || w.Body.Len() != 0 {
		t.Errorf("OPTIONS /userinfo: %d %q", w.Code, w.Body)
	}
	for name, want := range map[string]string{
		"Access-Control-Allow-Origin":      "*",
		"Access-Control-Allow-Methods":     "GET, POST",
		"Access-Control-Allow-Headers":     "Authorization",
		"Access-Control-Allow-Credentials": "",
	} {
		if got := w.Header().Get(name); got != want {
			t.Errorf("OPTIONS /userinfo: %s = %q, want %q", name, got, want)
		}
	}
	// No other endpoint gets a preflight answer.
	if w := do(h, "OPTIONS", "/token", pre); w.Header().Get("Access-Control-Allow-Headers") != "" {
		t.Errorf("OPTIONS /token allows headers: %v", w.Header())
	}

	for _, method := range []string{"PUT", "DELETE"} {
		if w := do(h, method, "/userinfo", nil); w.Code != http.StatusMethodNotAllowed || strings.Contains(w.Body.String(), "<html") {
			t.Errorf("%s /userinfo: %d %s", method, w.Code, w.Body)
		}
	}
}

// OIDC endpoints are cross-origin by design, so CrossOriginProtection
// covers /api/* only.
func TestCrossOriginProtectionOnlyOnAPI(t *testing.T) {
	h := testHandler(t)
	w := do(h, "POST", "/token", map[string]string{"Sec-Fetch-Site": "cross-site"})
	if w.Code == http.StatusForbidden {
		t.Fatalf("cross-site POST outside /api/ got 403")
	}
}

func TestNoStore(t *testing.T) {
	h := testHandler(t)
	cases := []struct {
		target string
		want   string
	}{
		{"/api/nope", "no-store"},
		{"/api/", "no-store"},
		{"/readyz", "no-store"},
		{"/healthz", ""},
		{"/apiary", "no-cache"}, // not under /api/: the SPA's index.html
	}
	for _, c := range cases {
		if got := do(h, "GET", c.target, nil).Header().Get("Cache-Control"); got != c.want {
			t.Errorf("GET %s: Cache-Control = %q, want %q", c.target, got, c.want)
		}
	}
	// Refused cross-origin requests aren't cached either.
	w := do(h, "POST", "/api/nope", map[string]string{"Sec-Fetch-Site": "cross-site"})
	if w.Code != 403 || w.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf("refused cross-origin POST: status %d, Cache-Control %q", w.Code, w.Header().Get("Cache-Control"))
	}
}

func TestBodyLimit(t *testing.T) {
	var readErr error
	h := outer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, readErr = io.ReadAll(r.Body)
	}))
	for _, n := range []int{maxBodyBytes, maxBodyBytes + 1} {
		r := httptest.NewRequest("POST", "/", strings.NewReader(strings.Repeat("a", n)))
		h.ServeHTTP(httptest.NewRecorder(), r)
		var mbe *http.MaxBytesError
		if tooBig := n > maxBodyBytes; tooBig != (readErr != nil && errors.As(readErr, &mbe)) {
			t.Errorf("body of %d bytes: read error %v", n, readErr)
		}
	}
}

func TestReadyz(t *testing.T) {
	path := filepath.Join(t.TempDir(), "iam.db")
	s, err := store.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	if w := do(testRoutes(t, s), "GET", "/readyz", nil); w.Code != 200 {
		t.Fatalf("writable DB: /readyz = %d %q", w.Code, w.Body)
	}
	s.Close()

	if err := os.Chmod(path, 0o444); err != nil {
		t.Fatal(err)
	}
	if f, err := os.OpenFile(path, os.O_WRONLY, 0); err == nil {
		f.Close()
		t.Skip("file still writable after chmod (running as root?)")
	}
	h := testRoutes(t, openStore(t, path))
	w := do(h, "GET", "/readyz", nil)
	if w.Code != http.StatusServiceUnavailable {
		t.Fatalf("read-only DB: /readyz = %d %q, want 503", w.Code, w.Body)
	}
	if w := do(h, "GET", "/healthz", nil); w.Code != 200 {
		t.Fatalf("read-only DB: /healthz = %d, want 200", w.Code)
	}
}

// writeCert writes a fresh self-signed localhost certificate and key and
// returns the certificate's serial number.
func writeCert(t *testing.T, certFile, keyFile string) *big.Int {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(certFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return serial
}

// startServer runs serve on a loopback port and returns its address and a
// function that cancels it and returns serve's result.
func startServer(t *testing.T, h http.Handler, certs *certReloader, poll time.Duration) (string, func() error) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- serve(ctx, ln, h, certs, poll, testLogger(t)) }()
	var stopped bool
	var result error
	stop := func() error {
		if !stopped {
			stopped = true
			cancel()
			result = <-done
		}
		return result
	}
	t.Cleanup(func() { stop() })
	return ln.Addr().String(), stop
}

// peerSerial completes a TLS handshake and returns the server
// certificate's serial number.
func peerSerial(t *testing.T, addr string) *big.Int {
	t.Helper()
	conn, err := tls.Dial("tcp", addr, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	return conn.ConnectionState().PeerCertificates[0].SerialNumber
}

// swapSecret mimics how the kubelet updates a mounted Secret: the files are
// symlinks through `..data`, which is atomically re-pointed at a new
// timestamped directory (PRD §8).
func swapSecret(t *testing.T, dir, version string) *big.Int {
	t.Helper()
	vdir := filepath.Join(dir, version)
	if err := os.Mkdir(vdir, 0o755); err != nil {
		t.Fatal(err)
	}
	serial := writeCert(t, filepath.Join(vdir, "tls.crt"), filepath.Join(vdir, "tls.key"))
	tmp := filepath.Join(dir, "..data_tmp")
	if err := os.Symlink(version, tmp); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(tmp, filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	return serial
}

func TestCertReloadByPolling(t *testing.T) {
	dir := t.TempDir()
	first := swapSecret(t, dir, "..v1")
	for _, f := range []string{"tls.crt", "tls.key"} {
		if err := os.Symlink(filepath.Join("..data", f), filepath.Join(dir, f)); err != nil {
			t.Fatal(err)
		}
	}
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	certs, err := loadCerts(certFile, keyFile, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	addr, _ := startServer(t, http.NotFoundHandler(), certs, 10*time.Millisecond)
	if got := peerSerial(t, addr); got.Cmp(first) != 0 {
		t.Fatalf("serial = %v, want %v", got, first)
	}

	waitSerial := func(want *big.Int) {
		t.Helper()
		deadline := time.Now().Add(5 * time.Second)
		for {
			got := peerSerial(t, addr)
			if got.Cmp(want) == 0 {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("serial = %v, want %v after reload", got, want)
			}
			time.Sleep(10 * time.Millisecond)
		}
	}
	second := swapSecret(t, dir, "..v2")
	waitSerial(second)

	// A broken update (key from another pair) keeps the current certificate.
	vdir := filepath.Join(dir, "..v3")
	if err := os.Mkdir(vdir, 0o755); err != nil {
		t.Fatal(err)
	}
	writeCert(t, filepath.Join(vdir, "tls.crt"), filepath.Join(t.TempDir(), "unused.key"))
	writeCert(t, filepath.Join(t.TempDir(), "unused.crt"), filepath.Join(vdir, "tls.key"))
	if err := os.Symlink("..v3", filepath.Join(dir, "..data_tmp")); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "..data_tmp"), filepath.Join(dir, "..data")); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond) // several poll ticks
	if got := peerSerial(t, addr); got.Cmp(second) != 0 {
		t.Fatalf("after a bad update, serial = %v, want the previous %v", got, second)
	}

	// The next good pair is picked up again.
	third := swapSecret(t, dir, "..v4")
	waitSerial(third)
}

func TestLoadCertsErrors(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if _, err := loadCerts(certFile, keyFile, testLogger(t)); err == nil {
		t.Fatal("missing files: no error")
	}
	writeCert(t, certFile, filepath.Join(dir, "other.key"))
	writeCert(t, filepath.Join(dir, "other.crt"), keyFile)
	_, err := loadCerts(certFile, keyFile, testLogger(t))
	if err == nil {
		t.Fatal("mismatched pair: no error")
	}
	if strings.Contains(err.Error(), "PRIVATE KEY") {
		t.Fatalf("error leaks file contents: %v", err)
	}
}

// SIGTERM (ctx cancelled) stops new connections and lets in-flight
// requests finish (PRD §8).
func TestGracefulShutdown(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writeCert(t, certFile, keyFile)
	certs, err := loadCerts(certFile, keyFile, testLogger(t))
	if err != nil {
		t.Fatal(err)
	}
	started := make(chan struct{})
	release := make(chan struct{})
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(started)
		<-release
		w.Write([]byte("done"))
	})
	addr, stop := startServer(t, h, certs, time.Hour)

	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	type result struct {
		body string
		err  error
	}
	resc := make(chan result, 1)
	go func() {
		resp, err := client.Get("https://" + addr + "/slow")
		if err != nil {
			resc <- result{err: err}
			return
		}
		defer resp.Body.Close()
		b, err := io.ReadAll(resp.Body)
		resc <- result{string(b), err}
	}()
	<-started

	stopped := make(chan error, 1)
	go func() { stopped <- stop() }()

	// New connections are refused once shutdown has begun.
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := net.DialTimeout("tcp", addr, time.Second)
		if err != nil {
			break
		}
		c.Close()
		if time.Now().After(deadline) {
			t.Fatal("listener still accepting after shutdown began")
		}
		time.Sleep(10 * time.Millisecond)
	}
	select {
	case err := <-stopped:
		t.Fatalf("serve returned %v before the in-flight request finished", err)
	default:
	}

	close(release)
	if r := <-resc; r.err != nil || r.body != "done" {
		t.Fatalf("in-flight request: %q, %v", r.body, r.err)
	}
	if err := <-stopped; err != nil {
		t.Fatalf("serve: %v", err)
	}
}

// SIGTERM while Run is still starting is a normal shutdown, not a failed
// start (PRD §8): Run returns nil and serves nothing. A startup error that
// isn't the cancellation is still returned when ctx is done.
func TestRunCancelledDuringStartup(t *testing.T) {
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	writeCert(t, certFile, keyFile)
	s := openStore(t, filepath.Join(dir, "iam.db"))
	cfg := func(cert string, out *syncBuffer) Config {
		logger := slog.New(slog.NewJSONHandler(out, nil))
		return Config{
			Listen: "127.0.0.1:0", TLSCert: cert, TLSKey: keyFile,
			Issuer: "https://localhost", Store: s,
			Audit: mustLog(t, 1, logger), Keys: mustKeys(t, 1), Logger: logger,
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	var out syncBuffer
	if err := Run(ctx, cfg(certFile, &out)); err != nil {
		t.Fatalf("cancelled start: Run = %v, want nil", err)
	}
	for _, msg := range []string{`"msg":"listening"`, `"msg":"audit"`} {
		if strings.Contains(out.String(), msg) {
			t.Errorf("cancelled start logged %s:\n%s", msg, out.String())
		}
	}
	if n := keyCount(t, s); n != 0 {
		t.Errorf("cancelled start created %d keys", n)
	}

	var bad syncBuffer
	if err := Run(ctx, cfg(filepath.Join(dir, "missing.crt"), &bad)); err == nil {
		t.Fatal("missing certificate with ctx done: Run = nil, want the load error")
	}
}

// TestOIDCMetadataRoutes: discovery and JWKS are wired, readable from any
// origin without credentials, and with /token the only routes with CORS (PRD
// §5.4); a wrong method never falls through to the SPA's HTML.
func TestOIDCMetadataRoutes(t *testing.T) {
	h := testHandler(t)
	origin := map[string]string{"Origin": "https://app.example.com"}
	for _, c := range []struct{ target, body string }{
		{"/.well-known/openid-configuration", `"issuer":"https://iam.example.com"`},
		{"/jwks.json", `"alg":"RS256"`},
	} {
		w := do(h, "GET", c.target, origin)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), c.body) {
			t.Errorf("GET %s: %d %s", c.target, w.Code, w.Body)
		}
		if got := w.Header().Get("Access-Control-Allow-Origin"); got != "*" {
			t.Errorf("GET %s: Access-Control-Allow-Origin = %q, want *", c.target, got)
		}
		if got := w.Header().Get("Access-Control-Allow-Credentials"); got != "" {
			t.Errorf("GET %s: Access-Control-Allow-Credentials = %q, want none", c.target, got)
		}
		if w.Header().Get("Content-Security-Policy") == "" {
			t.Errorf("GET %s: no security headers", c.target)
		}
		if w := do(h, "HEAD", c.target, nil); w.Code != http.StatusOK {
			t.Errorf("HEAD %s: %d", c.target, w.Code)
		}
		if w := do(h, "POST", c.target, origin); w.Code == http.StatusOK || strings.Contains(w.Body.String(), "<html") {
			t.Errorf("POST %s: %d %s", c.target, w.Code, w.Body)
		}
	}
	if got := do(h, "GET", "/jwks.json", nil).Header().Get("Cache-Control"); got != "public, max-age=3600" {
		t.Errorf("/jwks.json Cache-Control = %q", got)
	}
	// Nothing else is CORS-enabled: not the cookie-based API, not the UI.
	for _, target := range []string{"/api/admin/users", "/api/nope", "/healthz", "/readyz", "/", "/login", "/.well-known/nope"} {
		if got := do(h, "GET", target, origin).Header().Get("Access-Control-Allow-Origin"); got != "" {
			t.Errorf("GET %s: Access-Control-Allow-Origin = %q, want none", target, got)
		}
	}
}
