package server

import (
	"io"
	"io/fs"
	"net/http"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/rarugitu/iam/web"
)

const (
	testIndex = `<!doctype html><title>iam</title><script type="module" src="/assets/index-abc123.js"></script>`
	testJS    = `console.log("app")`
)

// testDist stands in for web/dist, which only holds .gitkeep until the UI
// is built.
var testDist = fstest.MapFS{
	".gitkeep":                {Data: nil},
	"index.html":              {Data: []byte(testIndex)},
	"assets/index-abc123.js":  {Data: []byte(testJS)},
	"assets/index-def456.css": {Data: []byte(`body{}`)},
	"favicon.ico":             {Data: []byte(testICO)},
	"apple-touch-icon.png":    {Data: []byte(testPNG)},
	"manifest.webmanifest":    {Data: []byte(testManifest)},
	"icon-512.png":            {Data: []byte(testPNG)},
	"sw.js":                   {Data: []byte(testJS)},
}

const testManifest = `{"id": "/", "name": "iam"}`

// The icons from web/public: only their signatures matter here.
const (
	testICO = "\x00\x00\x01\x00\x01\x00"
	testPNG = "\x89PNG\r\n\x1a\n"
)

// PRD §7: the embedded SPA. Client routes get index.html uncached, hashed
// assets get a long immutable cache, and server paths never fall through
// to the SPA.
func TestSPA(t *testing.T) {
	h := testHandler(t)
	cases := []struct {
		method, target string
		status         int
		cache          string // Cache-Control
		ctype          string // Content-Type prefix
		body           string // "" = don't check
	}{
		// Client routes (web/src/App.tsx) and unknown paths load the app,
		// which renders its own "not found" page.
		{"GET", "/", 200, "no-cache", "text/html", testIndex},
		{"GET", "/login", 200, "no-cache", "text/html", testIndex},
		{"GET", "/login?x=1", 200, "no-cache", "text/html", testIndex},
		{"GET", "/enroll", 200, "no-cache", "text/html", testIndex},
		{"GET", "/error?reason=client", 200, "no-cache", "text/html", testIndex},
		{"GET", "/some/deep/route", 200, "no-cache", "text/html", testIndex},
		{"GET", "/index.html", 200, "no-cache", "text/html", testIndex},
		{"HEAD", "/login", 200, "no-cache", "text/html", ""},
		// Hashed assets.
		{"GET", "/assets/index-abc123.js", 200, assetsCacheControl, "text/javascript", testJS},
		{"GET", "/assets/index-def456.css", 200, assetsCacheControl, "text/css", "body{}"},
		{"HEAD", "/assets/index-abc123.js", 200, assetsCacheControl, "text/javascript", ""},
		// A missing or stale asset is a 404, never index.html.
		{"GET", "/assets/index-old999.js", 404, "", "text/plain", ""},
		{"GET", "/assets/", 404, "", "text/plain", ""},
		{"GET", "/assets", 404, "", "text/plain", ""},
		// Top-level files from web/public: the icons. ".ico" isn't in
		// Go's built-in type table, so its type may come from sniffing.
		{"GET", "/favicon.ico", 200, "no-cache", "image/", testICO},
		{"GET", "/apple-touch-icon.png", 200, "no-cache", "image/png", testPNG},
		// The installable app (NAV §5.10): the manifest with its own type,
		// never a sniffed text/plain; its icons; and the service worker,
		// revalidated on every load, never with the assets' year-long cache.
		{"GET", "/manifest.webmanifest", 200, "no-cache", manifestContentType, testManifest},
		{"HEAD", "/manifest.webmanifest", 200, "no-cache", manifestContentType, ""},
		{"GET", "/icon-512.png", 200, "no-cache", "image/png", testPNG},
		{"GET", "/sw.js", 200, "no-cache", "text/javascript", testJS},
		{"POST", "/manifest.webmanifest", 405, "", "text/plain", ""},
		{"POST", "/sw.js", 405, "", "text/plain", ""},
		// Dotfiles are not served: the app loads instead.
		{"GET", "/.gitkeep", 200, "no-cache", "text/html", testIndex},
		// Server paths never fall through to the SPA, registered or not.
		{"GET", "/token", 404, "", "text/plain", ""},
		// /userinfo without a token is an RFC 6750 challenge (PRD §5.5).
		{"GET", "/userinfo", 401, "no-store", "", ""},
		{"PUT", "/userinfo", 405, "", "text/plain", ""},
		// /authorize without a client goes to iam's error page (PRD §5.4).
		{"GET", "/authorize", 302, "no-store", "", ""},
		{"POST", "/authorize", 303, "no-store", "", ""},
		{"PUT", "/authorize", 405, "", "text/plain", ""},
		{"HEAD", "/authorize", 405, "", "text/plain", ""},
		{"GET", "/jwks.json", 200, "public, max-age=3600", "application/json", ""},
		{"POST", "/jwks.json", 405, "", "text/plain", ""},
		// /logout without a session goes to the signed-out page (PRD §5.3).
		{"GET", "/logout", 302, "no-store", "", ""},
		{"POST", "/logout", 303, "no-store", "", ""},
		{"HEAD", "/logout", 405, "", "text/plain", ""},
		{"PUT", "/logout", 405, "", "text/plain", ""},
		{"GET", "/logout/x", 200, "no-cache", "text/html", testIndex},
		// The logout pages are client routes (PRD §5.7).
		{"GET", "/sign-out", 200, "no-cache", "text/html", testIndex},
		{"GET", "/signed-out", 200, "no-cache", "text/html", testIndex},
		{"GET", "/.well-known/openid-configuration", 200, "", "application/json", ""},
		{"POST", "/.well-known/openid-configuration", 405, "", "text/plain", ""},
		{"GET", "/.well-known/nope", 404, "", "text/plain", ""},
		{"GET", "/api/nope", 404, "no-store", "text/plain", ""},
		{"GET", "/api/login/begin", 405, "no-store", "text/plain", ""},
		// The login page's loopback notice (PRD §5.4): an unknown request
		// gets an empty object.
		{"GET", "/api/login/request?request=x", 200, "no-store", "application/json", "{}\n"},
		{"POST", "/api/login/request", 405, "no-store", "text/plain", ""},
		{"HEAD", "/api/nope", 404, "no-store", "", ""},
		{"GET", "/api", 307, "", "", ""}, // ServeMux redirects to /api/
		{"GET", "/healthz", 200, "", "text/plain", "ok\n"},
		// The SPA is GET/HEAD only.
		{"POST", "/login", 405, "", "text/plain", ""},
		{"PUT", "/", 405, "", "text/plain", ""},
	}
	for _, c := range cases {
		t.Run(c.method+" "+c.target, func(t *testing.T) {
			w := do(h, c.method, c.target, nil)
			if w.Code != c.status {
				t.Fatalf("status = %d, want %d", w.Code, c.status)
			}
			if got := w.Header().Get("Cache-Control"); got != c.cache {
				t.Errorf("Cache-Control = %q, want %q", got, c.cache)
			}
			if got := w.Header().Get("Content-Type"); !strings.HasPrefix(got, c.ctype) {
				t.Errorf("Content-Type = %q, want %q…", got, c.ctype)
			}
			if c.body != "" && w.Body.String() != c.body {
				t.Errorf("body = %q, want %q", w.Body.String(), c.body)
			}
			// httptest keeps error bodies written for HEAD; net/http drops them.
			if c.method == "HEAD" && c.status == 200 && w.Body.Len() != 0 {
				t.Errorf("HEAD returned a body")
			}
			// Every SPA response still gets the PRD §6 headers.
			if w.Header().Get("Content-Security-Policy") != contentSecurityPolicy {
				t.Errorf("missing CSP")
			}
		})
	}
}

// Before the UI is built web/dist holds only .gitkeep: every UI path is a
// 404 rather than an empty page or a directory listing.
func TestSPANotBuilt(t *testing.T) {
	h := spa(fstest.MapFS{".gitkeep": {}, "assets": {Mode: fs.ModeDir}})
	for _, target := range []string{"/", "/login", "/index.html", "/assets/", "/.gitkeep"} {
		if w := do(h, "GET", target, nil); w.Code != http.StatusNotFound {
			t.Errorf("GET %s: status %d, want 404", target, w.Code)
		}
	}
}

// Path tricks never escape dist or list a directory.
func TestSPAPaths(t *testing.T) {
	h := spa(testDist)
	for _, target := range []string{"/assets/../index.html", "/assets/%2e%2e/index.html", "/assets//index-abc123.js", "/assets/./index-abc123.js"} {
		w := do(h, "GET", target, nil)
		if w.Code == 200 && w.Body.String() != testJS {
			t.Errorf("GET %s: 200 with %q", target, w.Body.String())
		}
	}
}

// The binary's embedded build, when present, has index.html and its
// hashed assets: everything index.html references is served.
func TestEmbeddedDist(t *testing.T) {
	dist, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fs.Stat(dist, "index.html"); err != nil {
		t.Skip("web/dist not built (run npm --prefix web run build)")
	}
	h := spa(dist)
	w := do(h, "GET", "/login", nil)
	if w.Code != 200 || !strings.Contains(w.Body.String(), `<div id="root">`) {
		t.Fatalf("GET /login: %d %q", w.Code, w.Body.String())
	}
	assets, err := fs.ReadDir(dist, "assets")
	if err != nil || len(assets) == 0 {
		t.Fatalf("no assets: %v", err)
	}
	for _, a := range assets {
		r := do(h, "GET", "/assets/"+a.Name(), nil)
		if r.Code != 200 || r.Header().Get("Cache-Control") != assetsCacheControl {
			t.Errorf("/assets/%s: %d %q", a.Name(), r.Code, r.Header().Get("Cache-Control"))
		}
		if strings.HasSuffix(a.Name(), ".js") && !strings.HasPrefix(r.Header().Get("Content-Type"), "text/javascript") {
			t.Errorf("/assets/%s: Content-Type %q", a.Name(), r.Header().Get("Content-Type"))
		}
		b, _ := io.ReadAll(r.Body)
		if len(b) == 0 {
			t.Errorf("/assets/%s: empty", a.Name())
		}
	}
}
