package oidc

import (
	"bytes"
	"crypto/rsa"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/keys"
	"github.com/rarugitu/iam/internal/store"
)

const issuer = "https://iam.example.com"

var t0 = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

// env is an OIDC over a temp database with a settable clock.
type env struct {
	t    testing.TB
	path string
	s    *store.Store
	log  *audit.Log
	k    *keys.Keys
	now  time.Time
	op   *OIDC
	logs *bytes.Buffer
}

func newEnv(t testing.TB) *env { return newEnvFrom(t, "") }

// newEnvFrom is newEnv over a copy of the database file seed (none if
// seed is ""), such as one filled by test/footprint/seed.
func newEnvFrom(t testing.TB, seed string) *env {
	t.Helper()
	e := &env{t: t, path: filepath.Join(t.TempDir(), "iam.db"), now: t0, logs: new(bytes.Buffer)}
	if seed != "" {
		copyFile(t, seed, e.path)
	}
	e.s = openStore(t, e.path)
	if seed != "" {
		// The copy's signing keys (if a server ran on it) are sealed
		// with another master key; maintain makes the test's own.
		err := e.s.Write(t.Context(), func(tx *sql.Tx) error {
			_, err := tx.ExecContext(t.Context(), `DELETE FROM signing_keys`)
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
	}
	var err error
	logger := slog.New(slog.NewJSONHandler(io.MultiWriter(e.logs, t.Output()), nil))
	if e.log, err = audit.New(make([]byte, 32), logger, func() time.Time { return e.now }); err != nil {
		t.Fatal(err)
	}
	if e.k, err = keys.New(make([]byte, 32)); err != nil {
		t.Fatal(err)
	}
	if e.op, err = New(issuer, e.s, e.k, e.log, logger, func() time.Time { return e.now }); err != nil {
		t.Fatal(err)
	}
	e.maintain()
	return e
}

// copyFile copies the closed SQLite file src to dst.
func copyFile(t testing.TB, src, dst string) {
	t.Helper()
	if _, err := os.Stat(src + "-wal"); err == nil {
		t.Fatalf("%s-wal exists: close the seeding process first", src)
	}
	in, err := os.Open(src)
	if err != nil {
		t.Fatal(err)
	}
	defer in.Close()
	out, err := os.Create(dst)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(out, in); err != nil {
		t.Fatal(err)
	}
	if err := out.Close(); err != nil {
		t.Fatal(err)
	}
}

func openStore(t testing.TB, path string) *store.Store {
	t.Helper()
	s, err := store.Open(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	return s
}

// maintain runs scheduled key maintenance at e.now, as `iam serve` does.
func (e *env) maintain() {
	e.t.Helper()
	if err := e.log.Write(e.t.Context(), e.s, func(tx *audit.Tx) error { return e.k.Maintain(e.t.Context(), tx, e.now) }); err != nil {
		e.t.Fatal(err)
	}
}

// rotate runs `iam keys rotate [--emergency]` at e.now through its own
// store.Store on the same file, as the CLI does while the server runs.
func (e *env) rotate(emergency bool) keys.Info {
	e.t.Helper()
	cli := openStore(e.t, e.path)
	by := audit.Actor{ID: audit.ActorSystem}
	var info keys.Info
	err := e.log.Write(e.t.Context(), cli, func(tx *audit.Tx) error {
		var err error
		if emergency {
			info, _, err = e.k.RotateEmergency(e.t.Context(), tx, by, e.now)
		} else {
			info, err = e.k.Rotate(e.t.Context(), tx, by, e.now)
		}
		return err
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return info
}

func (e *env) get(h http.HandlerFunc, target string) *httptest.ResponseRecorder {
	w := httptest.NewRecorder()
	h(w, httptest.NewRequest(http.MethodGet, target, nil))
	return w
}

// jwk is a published key with every member it has; json decoding with
// DisallowUnknownFields catches extra members (x5c, private parts, ...).
type jwk struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	N   string `json:"n"`
	E   string `json:"e"`
}

// jwks fetches /jwks.json and checks the response around the keys.
func (e *env) jwks() []jwk {
	e.t.Helper()
	w := e.get(e.op.JWKS, "/jwks.json")
	if w.Code != http.StatusOK {
		e.t.Fatalf("status %d: %s", w.Code, w.Body)
	}
	if got := w.Header().Get("Content-Type"); got != "application/json" {
		e.t.Fatalf("Content-Type = %q", got)
	}
	if got := w.Header().Get("Cache-Control"); got != "public, max-age=3600" {
		e.t.Fatalf("Cache-Control = %q, want 1 h (PRD §5.5)", got)
	}
	var set struct {
		Keys []jwk `json:"keys"`
	}
	dec := json.NewDecoder(w.Body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(&set); err != nil {
		e.t.Fatalf("decode %s: %v", w.Body, err)
	}
	return set.Keys
}

// want is the JWK every stored key must be published as, built from
// keys.List without go-jose so the encoding is checked independently.
func (e *env) want() map[string]jwk {
	e.t.Helper()
	out := map[string]jwk{}
	var infos []keys.Info
	err := e.s.Read(e.t.Context(), func(tx *sql.Tx) error {
		var err error
		infos, err = keys.List(e.t.Context(), tx, e.now)
		return err
	})
	if err != nil {
		e.t.Fatal(err)
	}
	for _, k := range infos {
		out[k.Kid] = wantJWK(k.Kid, k.Public)
	}
	return out
}

func wantJWK(kid string, pub *rsa.PublicKey) jwk {
	b64 := base64.RawURLEncoding.EncodeToString
	return jwk{
		Kty: "RSA", Use: "sig", Alg: "RS256", Kid: kid,
		N: b64(pub.N.Bytes()),
		E: b64(big.NewInt(int64(pub.E)).Bytes()),
	}
}

// TestDiscoveryGolden: the metadata is exactly PRD §5.4's, nothing more.
func TestDiscoveryGolden(t *testing.T) {
	e := newEnv(t)
	const golden = `{
  "issuer": "https://iam.example.com",
  "authorization_endpoint": "https://iam.example.com/authorize",
  "token_endpoint": "https://iam.example.com/token",
  "userinfo_endpoint": "https://iam.example.com/userinfo",
  "jwks_uri": "https://iam.example.com/jwks.json",
  "end_session_endpoint": "https://iam.example.com/logout",
  "scopes_supported": ["openid", "profile"],
  "response_types_supported": ["code"],
  "response_modes_supported": ["query"],
  "grant_types_supported": ["authorization_code"],
  "subject_types_supported": ["public"],
  "id_token_signing_alg_values_supported": ["RS256"],
  "token_endpoint_auth_methods_supported": ["none"],
  "code_challenge_methods_supported": ["S256"],
  "claims_supported": ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "preferred_username", "roles"],
  "request_uri_parameter_supported": false,
  "authorization_response_iss_parameter_supported": true
}`
	w := e.get(e.op.Discovery, "/.well-known/openid-configuration")
	if w.Code != http.StatusOK {
		t.Fatalf("status %d", w.Code)
	}
	if got := w.Header().Get("Content-Type"); got != "application/json" {
		t.Fatalf("Content-Type = %q", got)
	}
	var want bytes.Buffer
	if err := json.Compact(&want, []byte(golden)); err != nil {
		t.Fatal(err)
	}
	if got := w.Body.String(); got != want.String() {
		t.Fatalf("discovery =\n%s\nwant\n%s", got, want.String())
	}
}

// TestDiscoveryNegative names what discovery must never advertise: these
// are PRD §3 non-goals or defaults that would claim unbuilt features.
func TestDiscoveryNegative(t *testing.T) {
	e := newEnv(t)
	var doc map[string]any
	if err := json.Unmarshal(e.get(e.op.Discovery, "/").Body.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	for _, field := range []string{
		"request_parameter_supported",   // defaults to false; only true would matter
		"registration_endpoint",         // no dynamic registration
		"revocation_endpoint",           // no revocation (PRD §5.5)
		"introspection_endpoint",        // apps verify locally
		"claims_parameter_supported",    // claims is ignored
		"check_session_iframe",          // no session management
		"frontchannel_logout_supported", // no front/back-channel logout (PRD §5.3)
		"backchannel_logout_supported",  //
		"userinfo_signing_alg_values_supported",
	} {
		if _, ok := doc[field]; ok {
			t.Errorf("discovery advertises %s", field)
		}
	}
	if v, ok := doc["request_uri_parameter_supported"]; !ok || v != false {
		t.Errorf("request_uri_parameter_supported = %v (present %v), want an explicit false", v, ok)
	}
	for field, bad := range map[string]string{
		"id_token_signing_alg_values_supported": "none",
		"token_endpoint_auth_methods_supported": "client_secret_basic",
		"code_challenge_methods_supported":      "plain",
		"grant_types_supported":                 "refresh_token",
		"response_types_supported":              "id_token",
		"response_modes_supported":              "fragment",
		"scopes_supported":                      "email",
	} {
		list, _ := doc[field].([]any)
		if len(list) == 0 {
			t.Errorf("%s missing", field)
		}
		for _, v := range list {
			if v == bad {
				t.Errorf("%s lists %q", field, bad)
			}
		}
	}
	for _, field := range []string{"issuer", "authorization_endpoint", "token_endpoint", "userinfo_endpoint", "jwks_uri", "end_session_endpoint"} {
		if s, _ := doc[field].(string); !strings.HasPrefix(s, issuer) {
			t.Errorf("%s = %q, want under %s", field, s, issuer)
		}
	}
}

// TestJWKSLifecycle: /jwks.json publishes next, active and retired keys
// and drops deleted ones (PRD §5.5), reading the database on every request
// so CLI rotations show up without a restart (PRD §7).
func TestJWKSLifecycle(t *testing.T) {
	e := newEnv(t)
	check := func(step string, wantKids ...string) {
		t.Helper()
		got := e.jwks()
		want := e.want()
		var kids []string
		for _, k := range got {
			kids = append(kids, k.Kid)
			if k != want[k.Kid] {
				t.Fatalf("%s: published %+v, want %+v", step, k, want[k.Kid])
			}
			n, _ := base64.RawURLEncoding.DecodeString(k.N)
			if bits := new(big.Int).SetBytes(n).BitLen(); bits < 2048 {
				t.Fatalf("%s: %s is %d bits", step, k.Kid, bits)
			}
		}
		if !slices.Equal(kids, wantKids) {
			t.Fatalf("%s: kids %v, want %v", step, kids, wantKids)
		}
		if len(want) != len(got) {
			t.Fatalf("%s: %d stored keys, %d published", step, len(want), len(got))
		}
	}

	first := e.jwks()
	if len(first) != 1 {
		t.Fatalf("first run publishes %d keys, want 1", len(first))
	}
	a := first[0].Kid
	check("first run", a)

	// `iam keys rotate` from another process: the next key is published
	// at once, 24 h before it signs.
	e.now = t0.Add(10 * 24 * time.Hour)
	b := e.rotate(false).Kid
	if b == a {
		t.Fatal("rotation reused the kid")
	}
	check("next published", a, b)

	// It signs; the old one stays published as retired.
	e.now = e.now.Add(keys.PublishLead)
	check("old key retired", a, b)

	// Still published until maintenance deletes it after the grace.
	e.now = e.now.Add(keys.RetireGrace - time.Second)
	e.maintain()
	check("within retire grace", a, b)
	e.now = e.now.Add(time.Second)
	e.maintain()
	check("retired key deleted", b)

	// Three at once: retired, active and next.
	c := e.rotate(false).Kid
	e.now = e.now.Add(keys.PublishLead)
	d := e.rotate(false).Kid
	check("retired, active, next", b, c, d)

	// --emergency drops everything else from JWKS at once.
	x := e.rotate(true).Kid
	check("emergency", x)
}

// TestJWKSStoreError: a failing read is a bare 500 with nothing cached and
// nothing internal in the body.
func TestJWKSStoreError(t *testing.T) {
	e := newEnv(t)
	e.s.Close()
	w := e.get(e.op.JWKS, "/jwks.json")
	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status %d, want 500", w.Code)
	}
	if cc := w.Header().Get("Cache-Control"); cc != "" {
		t.Fatalf("error response is cacheable: %q", cc)
	}
	if body := w.Body.String(); strings.Contains(body, "sql") || strings.Contains(body, "keys") {
		t.Fatalf("body leaks internals: %q", body)
	}
	if !strings.Contains(e.logs.String(), `"path":"/jwks.json"`) {
		t.Fatalf("error not logged: %s", e.logs)
	}
}
