package server

import (
	"io"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"
)

// Cache lifetimes for the embedded UI (PRD §7). Vite puts a content hash
// in every file name under assets/, so those never change; index.html
// names the current hashes and must be revalidated on every load.
const (
	assetsCacheControl = "public, max-age=31536000, immutable"
	indexCacheControl  = "no-cache"
)

// manifestContentType is the web app manifest's media type (NAV §5.10).
const manifestContentType = "application/manifest+json"

// serverPaths are handled by Go, never by the SPA: the JSON API, the
// probes and the OIDC endpoints (PRD §5.4), registered or not yet. A GET
// for one of them that no GET pattern serves (wrong method, unknown
// /api/ path) must be a plain 404, not the UI's index.html, or a client
// expecting JSON would get a 200 HTML page.
var serverPaths = []string{"/api", "/healthz", "/readyz", "/authorize", "/token", "/userinfo", "/jwks.json", "/logout"}

// serverPrefixes are subtrees owned by Go.
var serverPrefixes = []string{"/api/", "/.well-known/"}

// spa serves the embedded React build (PRD §7: "/* embedded React SPA").
// dist is the Vite output directory (web/dist). Files under assets/ are
// served with a year-long immutable cache and are 404 when missing, so a
// stale hashed URL never gets HTML. Any other path that is not a file and
// not a server path gets index.html, uncached, so client routes such as
// /login and /enroll load the app, which renders its own "not found".
func spa(dist fs.FS) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		p := r.URL.Path
		if p == "/assets" || strings.HasPrefix(p, "/assets/") {
			if !serveFile(w, r, dist, strings.TrimPrefix(p, "/"), assetsCacheControl) {
				http.NotFound(w, r)
			}
			return
		}
		if isServerPath(p) {
			http.NotFound(w, r)
			return
		}
		// Other top-level files from web/public and the service worker:
		// favicon.ico, apple-touch-icon.png, the web app manifest and its
		// icons, and sw.js (NAV §5.10). They are revalidated on every load,
		// so a release's manifest and worker reach browsers at once.
		// Dotfiles such as the committed dist/.gitkeep are not served.
		if name := strings.TrimPrefix(p, "/"); name != "index.html" && !strings.HasPrefix(name, ".") &&
			serveFile(w, r, dist, name, indexCacheControl) {
			return
		}
		if !serveFile(w, r, dist, "index.html", indexCacheControl) {
			// The UI wasn't built into this binary (only dist/.gitkeep).
			http.NotFound(w, r)
		}
	})
}

func isServerPath(p string) bool {
	for _, s := range serverPaths {
		if p == s {
			return true
		}
	}
	for _, s := range serverPrefixes {
		if strings.HasPrefix(p, s) {
			return true
		}
	}
	return false
}

// serveFile writes the regular file name from dist with cacheControl and
// reports whether it existed. Directories are never listed.
func serveFile(w http.ResponseWriter, r *http.Request, dist fs.FS, name, cacheControl string) bool {
	if !fs.ValidPath(name) || name == "." {
		return false
	}
	f, err := dist.Open(name)
	if err != nil {
		return false
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		return false
	}
	// embed.FS files are seekable; ServeContent needs that for Range.
	content, ok := f.(io.ReadSeeker)
	if !ok {
		return false
	}
	w.Header().Set("Cache-Control", cacheControl)
	if path.Ext(name) == ".webmanifest" {
		// Go's MIME table doesn't know .webmanifest, and a sniffed
		// text/plain would be wrong (NAV §5.10).
		w.Header().Set("Content-Type", manifestContentType)
	}
	// Embedded files have no modification time; ServeContent picks the
	// Content-Type from the extension and handles HEAD and Range.
	http.ServeContent(w, r, name, time.Time{}, content)
	return true
}
