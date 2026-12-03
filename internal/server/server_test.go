package server

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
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
	c, err := authn.NewCeremonies("https://iam.example.com", time.Now)
	if err != nil {
		t.Fatal(err)
	}
	return routes(s, logger, api.New("https://iam.example.com", s, log, c, logger, time.Now), testDist)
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
