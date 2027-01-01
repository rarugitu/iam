// Package server is iam's HTTPS front end (PRD §6, §7, §8): the one place
// routes are registered, the middleware every response passes through,
// TLS with certificate reload by polling, probes and graceful shutdown.
package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"time"

	"github.com/rarugitu/iam/internal/api"
	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/authn"
	"github.com/rarugitu/iam/internal/keys"
	"github.com/rarugitu/iam/internal/oidc"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/store"
	"github.com/rarugitu/iam/web"
)

// Limits and timeouts are constants, not settings (PRD §8).
const (
	// maxBodyBytes caps every request body. The largest legitimate one is
	// a WebAuthn registration response, a few KB.
	maxBodyBytes = 64 << 10

	// certPollInterval is how often the TLS files are re-read. Kubernetes
	// updates a mounted Secret by swapping a symlink, so iam polls instead
	// of watching (PRD §8); cert-manager renews weeks before expiry.
	certPollInterval = time.Minute

	// shutdownTimeout bounds the drain of in-flight requests on SIGTERM; it
	// stays under Kubernetes' default 30 s termination grace period.
	shutdownTimeout = 25 * time.Second

	// readyTimeout bounds the /readyz check while another process holds
	// the write lock.
	readyTimeout = 2 * time.Second

	// HTTP timeouts: there is no rate limiting (PRD §6), so slow clients
	// must not hold connections open.
	readHeaderTimeout = 10 * time.Second
	readTimeout       = 30 * time.Second
	writeTimeout      = 30 * time.Second
	idleTimeout       = 2 * time.Minute
)

// Config is what Run needs.
type Config struct {
	Listen  string // host:port
	TLSCert string // PEM certificate chain file
	TLSKey  string // PEM private key file
	Issuer  string // validated https://<host>: WebAuthn RP ID and origin
	Store   *store.Store
	Audit   *audit.Log
	Keys    *keys.Keys
	Logger  *slog.Logger
}

// Run serves HTTPS on cfg.Listen until ctx is cancelled (SIGTERM), then
// stops accepting connections and drains in-flight requests (PRD §8). It
// returns nil after a clean shutdown, including one that ctx asks for
// while Run is still starting: a startup step that fails only because ctx
// is done is a shutdown, not a failed start.
func Run(ctx context.Context, cfg Config) error {
	err := run(ctx, cfg)
	if err != nil && ctx.Err() != nil && errors.Is(err, ctx.Err()) {
		cfg.Logger.Info("stopped during startup")
		return nil
	}
	return err
}

func run(ctx context.Context, cfg Config) error {
	certs, err := loadCerts(cfg.TLSCert, cfg.TLSKey, cfg.Logger)
	if err != nil {
		return err
	}
	ceremonies, err := authn.NewCeremonies(cfg.Issuer, time.Now, cfg.Logger)
	if err != nil {
		return err
	}
	// PRD §5.5: refuse to start when the master key can't open the stored
	// keys. Check before the witness emits the chain head: a refused start
	// under a replaced key must not add a line for the head entry with the
	// new key's master_key_fingerprint, which the lost-key runbook compares
	// with the fingerprint --emergency prints (PRD §5.8).
	if err := checkKeys(ctx, cfg.Keys, cfg.Store); err != nil {
		return err
	}
	// The container log witnesses CLI-written entries too (PRD §5.8).
	stopWitness, err := cfg.Audit.Witness(ctx, cfg.Store, audit.WitnessPoll)
	if err != nil {
		return err
	}
	defer stopWitness()
	// PRD §5.5: check again (a CLI command may have run since), create the
	// first key on first run, then rotate automatically.
	if err := startKeys(ctx, cfg.Keys, cfg.Audit, cfg.Store); err != nil {
		return err
	}
	stopKeys := maintainKeys(ctx, cfg.Keys, cfg.Audit, cfg.Store, keys.MaintainInterval, time.Now, cfg.Logger)
	defer stopKeys()
	stopPrune := pruneAudit(ctx, cfg.Audit, cfg.Store, audit.PruneInterval, cfg.Logger)
	defer stopPrune()
	op, err := oidc.New(cfg.Issuer, cfg.Store, cfg.Keys, cfg.Audit, cfg.Logger, time.Now)
	if err != nil {
		return err
	}
	ui := api.New(cfg.Issuer, cfg.Store, cfg.Audit, ceremonies, cfg.Logger, time.Now, api.Pending{Resume: op.Resume, Hold: op.Hold, Continue: op.Continue, LoginInfo: op.LoginInfo}, op.PostLogoutRedirect)
	dist, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		return fmt.Errorf("server: %w", err)
	}
	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		return fmt.Errorf("server: %w", err)
	}
	return serve(ctx, ln, routes(cfg.Store, cfg.Keys, cfg.Logger, ui, op, dist), certs, certPollInterval, cfg.Logger)
}

// serve runs h over TLS on ln until ctx is done. It closes ln.
func serve(ctx context.Context, ln net.Listener, h http.Handler, certs *certReloader, poll time.Duration, logger *slog.Logger) error {
	srv := &http.Server{
		Handler: h,
		TLSConfig: &tls.Config{
			MinVersion:     tls.VersionTLS12,
			GetCertificate: certs.get,
		},
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	pollCtx, stopPoll := context.WithCancel(ctx)
	defer stopPoll()
	go certs.poll(pollCtx, poll)

	errc := make(chan error, 1)
	go func() { errc <- srv.ServeTLS(ln, "", "") }()
	logger.Info("listening", "addr", ln.Addr().String())

	select {
	case err := <-errc:
		return fmt.Errorf("server: %w", err)
	case <-ctx.Done():
	}
	logger.Info("shutting down: draining in-flight requests")
	sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(sctx); err != nil {
		srv.Close()
		return fmt.Errorf("server: shutdown: %w", err)
	}
	if err := <-errc; !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("server: %w", err)
	}
	logger.Info("stopped")
	return nil
}

// routes registers every route (iam-conventions: one function). OIDC
// endpoints go on mux (keep spa.go's serverPaths in step), the UI's JSON
// API on apiMux. dist is the built web UI.
func routes(s *store.Store, k *keys.Keys, logger *slog.Logger, ui *api.API, op *oidc.OIDC, dist fs.FS) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", healthz)
	mux.Handle("GET /readyz", newReadiness(readyCheck(s, k, time.Now), time.Now, logger))

	// OIDC (PRD §5.4, §5.5).
	mux.Handle("GET /.well-known/openid-configuration", cors(op.Discovery))
	mux.Handle("GET /jwks.json", cors(op.JWKS))
	// Cross-origin by design: no CORS, no CrossOriginProtection (PRD §6).
	mux.HandleFunc("GET /authorize", op.Authorize)
	mux.HandleFunc("POST /authorize", op.Authorize)
	// Public clients call it from the browser (PRD §5.4 CORS).
	mux.Handle("POST /token", cors(op.Token))
	// An Authorization header makes browsers send a CORS preflight first.
	mux.Handle("GET /userinfo", cors(op.UserInfo))
	mux.Handle("POST /userinfo", cors(op.UserInfo))
	mux.Handle("OPTIONS /userinfo", cors(userinfoPreflight))
	// RP-initiated logout (PRD §5.3): not CORS, not CrossOriginProtection;
	// it ends a session at once only for a matching id_token_hint and
	// otherwise sends the user to the confirmation page.
	mux.HandleFunc("GET /logout", op.Logout)
	mux.HandleFunc("POST /logout", op.Logout)

	apiMux := http.NewServeMux()
	// Enrollment and re-enroll links (PRD §5.2).
	apiMux.HandleFunc("POST /api/enroll/begin", ui.EnrollBegin)
	apiMux.HandleFunc("POST /api/enroll/finish", ui.EnrollFinish)
	// Usernameless passkey login (PRD §5.2, §5.3).
	apiMux.HandleFunc("POST /api/login/begin", ui.LoginBegin)
	apiMux.HandleFunc("POST /api/login/finish", ui.LoginFinish)
	// The login page names the app and says why it asks (PRD §5.4).
	apiMux.HandleFunc("GET /api/login/request", ui.LoginRequest)
	// The logout confirmation page's "Sign out" (PRD §5.3, §5.7).
	apiMux.HandleFunc("POST /api/logout", ui.Logout)
	// My passkeys (PRD §5.2, §5.7): every handler is an api.SelfHandler,
	// registered only through ui.SignedIn, which requires a live session.
	self := func(pattern string, h api.SelfHandler) { apiMux.HandleFunc(pattern, ui.SignedIn(h)) }
	// The signed-in user for the top bar, home routing and the session end
	// on My passkeys (NAV §5.3). ui.Me runs the same live-session check as
	// the self handlers, but needs the session itself.
	apiMux.HandleFunc("GET /api/me", ui.Me)
	// The login page's single-passkey nudge hands back to the app here.
	self("POST /api/login/continue", ui.ContinueLogin)
	self("GET /api/passkeys", ui.MyPasskeys)
	self("POST /api/passkeys/begin", ui.AddPasskeyBegin)
	self("POST /api/passkeys/finish", ui.AddPasskeyFinish)
	self("PUT /api/passkeys/{id}", ui.RenamePasskey)
	self("DELETE /api/passkeys/{id}", ui.RemoveMyPasskey)
	// Admin API (PRD §5.6, §5.7): every handler is an api.AdminHandler, so
	// it can only be registered through ui.Admin, which checks admin on
	// iam on every request.
	admin := func(pattern string, h api.AdminHandler) { apiMux.HandleFunc(pattern, ui.Admin(h)) }
	admin("GET /api/admin/users", ui.ListUsers)
	admin("POST /api/admin/users", ui.CreateUser)
	admin("GET /api/admin/users/{sub}", ui.GetUser)
	admin("DELETE /api/admin/users/{sub}", ui.DeleteUser)
	admin("PUT /api/admin/users/{sub}/description", ui.SetDescription)
	admin("POST /api/admin/users/{sub}/disable", ui.DisableUser)
	admin("POST /api/admin/users/{sub}/enable", ui.EnableUser)
	admin("POST /api/admin/users/{sub}/link", ui.IssueLink)
	admin("DELETE /api/admin/users/{sub}/passkeys/{id}", ui.RemovePasskey)
	admin("DELETE /api/admin/users/{sub}/sessions", ui.EndSessions)
	admin("PUT /api/admin/users/{sub}/roles/{client}/{role}", ui.GrantRole)
	admin("DELETE /api/admin/users/{sub}/roles/{client}/{role}", ui.RevokeRole)
	admin("GET /api/admin/clients", ui.ListClients)
	admin("POST /api/admin/clients", ui.CreateClient)
	admin("DELETE /api/admin/clients/{client}", ui.DeleteClient)
	admin("POST /api/admin/clients/{client}/redirect_uris", ui.AddURI(rbac.KindLogin))
	admin("DELETE /api/admin/clients/{client}/redirect_uris", ui.RemoveURI(rbac.KindLogin))
	admin("POST /api/admin/clients/{client}/post_logout_redirect_uris", ui.AddURI(rbac.KindPostLogout))
	admin("DELETE /api/admin/clients/{client}/post_logout_redirect_uris", ui.RemoveURI(rbac.KindPostLogout))
	admin("POST /api/admin/clients/{client}/roles", ui.CreateRole)
	admin("PUT /api/admin/clients/{client}/roles/{role}", ui.RenameRole)
	admin("DELETE /api/admin/clients/{client}/roles/{role}", ui.DeleteRole)
	admin("GET /api/admin/audit", ui.ListAudit)
	admin("GET /api/admin/audit/verification", ui.AuditStatus)
	mux.Handle("/api/", apiMiddleware(apiMux))

	// Everything else is the embedded React SPA (PRD §7). The pattern has
	// no method because "GET /" conflicts with "/api/"; spa refuses
	// anything but GET and HEAD itself.
	mux.Handle("/", spa(dist))

	return outer(mux)
}

// outer is what every request passes through before the mux: the PRD §6
// headers and the body size cap.
func outer(h http.Handler) http.Handler {
	return securityHeaders(http.MaxBytesHandler(h, maxBodyBytes))
}

// The CSP allows only same-origin resources and no inline code (PRD §6).
// It has no form-action: Chrome applies form-action to the redirects that
// follow a form POST, which would block /authorize and /logout from
// redirecting to the apps.
const contentSecurityPolicy = "default-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"

// securityHeaders sets the PRD §6 headers on every response.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", contentSecurityPolicy)
		h.Set("Strict-Transport-Security", "max-age=63072000")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Content-Type-Options", "nosniff")
		next.ServeHTTP(w, r)
	})
}

// apiMiddleware wraps the UI's JSON API (PRD §5.7): responses are never
// cached and cross-origin state-changing requests are refused using Fetch
// Metadata, on top of SameSite cookies; there are no CSRF tokens (PRD §6).
func apiMiddleware(next http.Handler) http.Handler {
	protected := http.NewCrossOriginProtection().Handler(next)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		protected.ServeHTTP(w, r)
	})
}

// cors lets any origin read the response, without credentials (PRD §5.4).
// Only discovery, /jwks.json, /token and /userinfo use it; none of them
// reads cookies, so restricting origins would add nothing.
func cors(h http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		h(w, r)
	})
}

// userinfoPreflight answers the CORS preflight that a browser app sends
// before calling /userinfo with its access token in the Authorization
// header (PRD §5.4 CORS, §5.5 Userinfo). Credentials stay disallowed.
func userinfoPreflight(w http.ResponseWriter, _ *http.Request) {
	h := w.Header()
	h.Set("Access-Control-Allow-Methods", "GET, POST")
	h.Set("Access-Control-Allow-Headers", "Authorization")
	w.WriteHeader(http.StatusNoContent)
}

// healthz reports that the process is up (PRD §8 liveness probe).
func healthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Write([]byte("ok\n"))
}
