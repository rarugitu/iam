package oidc

import (
	"database/sql"
	"errors"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/session"
)

// maxEchoed caps state and nonce (also on /logout). Some app libraries
// encode data in state (ASP.NET Core's OpenIdConnect handler sends about
// 1-2 KB), so the cap is generous; RFC 6749 §4.1.1 sets none. /authorize
// keeps both in the pending store while the user signs in, which PRD §6
// bounds by MaxPendingBytes, and stores the nonce with the code.
const maxEchoed = 4096

// Reasons for iam's error page (web/src/pages/ErrorPage.tsx). An invalid
// client_id or redirect_uri, or a request too broken to read, shows that
// page and never redirects to the app (PRD §5.4).
const (
	reasonClient      = "client"
	reasonRedirectURI = "redirect_uri"
	reasonRequest     = "request"
	reasonExpired     = "expired" // the login page's request ID is unknown, used or expired
	reasonBusy        = "busy"    // expired, while a flood pushes requests out (pendingStore.busy)
)

// authRequest is a validated authorization request: everything the code,
// and later the ID token, needs.
type authRequest struct {
	ClientID      string
	RedirectURI   string // exactly as sent; it matched a registered URI
	State         string // "" when not sent
	Nonce         string // "" when not sent
	Scope         string // granted: "openid" or "openid profile"
	CodeChallenge string // S256
	// Re-authentication (PRD §5.4).
	PromptNone  bool
	PromptLogin bool
	MaxAge      int    // seconds; -1 when not sent
	HintSub     string // sub of a verified id_token_hint; "" when none
	// SignedIn says the browser had a valid session when it sent the
	// request. Only for the login page to explain itself (LoginInfo).
	SignedIn bool
}

// authError is an error response sent to the app's redirect URI (RFC 6749
// §4.1.2.1, OIDC Core §3.1.2.6).
type authError struct {
	code, description string
}

// Authorize handles /authorize, GET (query) and POST (form body) (PRD
// §5.4, OIDC Core §3.1.2.1). In order:
//
//  1. An unreadable request, or a client_id or redirect_uri that is
//     missing, repeated, unknown, the built-in iam client, or not
//     registered for the client, sends the browser to iam's error page and
//     never to the app.
//  2. A POST without the session cookie (a cross-site form POST, which
//     carries no SameSite=Lax cookie) is repeated as a GET with the same
//     parameters, so the browser's session and binding cookie count.
//  3. Every other problem goes back to the redirect URI as an RFC 6749
//     error with state and iss: request and request_uri are not supported,
//     parameters must not repeat, response_type must be code, scope must
//     include openid, PKCE must be S256, prompt=none can't be combined, and
//     max_age must be a number. Unknown parameters, other prompt values,
//     claims, login_hint, acr_values, display and ui_locales are ignored.
//  4. The browser's session (which counts as activity, PRD §5.3) must
//     belong to an active user, and a new passkey ceremony is needed for
//     a loopback redirect URI, for prompt=login, for a session at least
//     max_age seconds old, and for an id_token_hint naming someone else
//     (a hint iam didn't sign counts as missing; a store error while
//     checking it is a 500, never "missing", OIDC Core §3.1.2.1). Then
//     prompt=none answers login_required; otherwise the request waits in
//     the pending store, bound to this browser by BrowserCookieName, while
//     the login page runs the ceremony.
//  5. Otherwise iam issues a code and redirects with code, state and iss
//     (RFC 9207).
//
// Every response is a bare redirect without a body, so prompt=none works
// in a hidden iframe (PRD §5.4).
func (o *OIDC) Authorize(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodHead {
		// The GET pattern also matches HEAD; a HEAD must not issue codes.
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
		return
	}
	// Responses carry codes; never cache them.
	w.Header().Set("Cache-Control", "no-store")
	params, ok := authorizeParams(r)
	if !ok {
		o.errorPage(w, r, reasonRequest)
		return
	}
	ctx := r.Context()
	clientID, okClient := single(params, "client_id")
	redirectURI, okURI := single(params, "redirect_uri")
	if !okClient || clientID == "" || clientID == "iam" || !rbac.ValidClientID(clientID) {
		o.errorPage(w, r, reasonClient)
		return
	}
	var known, allowed bool
	err := o.store.Read(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT EXISTS (SELECT 1 FROM clients WHERE client_id = ?)`, clientID).Scan(&known)
		if err != nil || !known || !okURI || redirectURI == "" {
			return err
		}
		allowed, err = rbac.RedirectURIAllowed(ctx, tx, clientID, rbac.KindLogin, redirectURI)
		return err
	})
	switch {
	case err != nil:
		o.internalError(w, r, err)
		return
	case !known:
		o.errorPage(w, r, reasonClient)
		return
	case !allowed:
		o.errorPage(w, r, reasonRedirectURI)
		return
	}

	if _, err := r.Cookie(session.CookieName); err != nil && r.Method == http.MethodPost {
		// A form POST from an app on another site arrives without the
		// SameSite=Lax cookies (session and BrowserCookieName), which would
		// force a new login and replace the browser binding of other tabs'
		// pending requests. Browsers send Lax cookies on a top-level GET,
		// so repeat the request as one (as Logout does).
		redirect(w, r, "/authorize?"+params.Encode())
		return
	}

	// From here on the redirect URI is trusted: errors go to the app.
	state, okState := single(params, "state")
	if !okState || len(state) > maxEchoed {
		// Not echoed: it is repeated or too long.
		o.redirectError(w, r, redirectURI, "", authError{"invalid_request", "state must be sent at most once and be at most " + strconv.Itoa(maxEchoed) + " bytes"})
		return
	}
	req, aerr := o.parseAuthRequest(params)
	if aerr != nil {
		o.redirectError(w, r, redirectURI, state, *aerr)
		return
	}
	if hint := params.Get("id_token_hint"); hint != "" {
		// A hint iam can't verify counts as missing, as for /logout (PRD
		// §5.3): it is a hint, not a credential, and apps check sub
		// themselves. Any other error (the store failing) must not drop
		// it: without the hint, prompt=none would issue a code for the
		// session's user although the app asked about someone else.
		h, err := o.verifyIDToken(ctx, hint)
		switch {
		case errors.Is(err, errBadIDToken):
			o.logger.Info("authorize: id_token_hint ignored", "err", err)
		case err != nil:
			o.internalError(w, r, err)
			return
		}
		req.HintSub = h.Sub
	}
	req.ClientID, req.RedirectURI, req.State = clientID, redirectURI, state

	sess, err := session.Get(ctx, o.store, o.now(), r)
	signedIn := err == nil
	switch {
	case errors.Is(err, session.ErrNoSession):
		if _, cerr := r.Cookie(session.CookieName); cerr == nil {
			http.SetCookie(w, session.ClearCookie())
		}
	case err != nil:
		o.internalError(w, r, err)
		return
	}
	if !signedIn || needsLogin(req, sess, o.now().Unix()) {
		if req.PromptNone {
			o.redirectError(w, r, redirectURI, state, authError{"login_required", "the user must sign in"})
			return
		}
		req.SignedIn = signedIn
		id := o.pending.add(req, bindBrowser(w, r))
		redirect(w, r, "/login?"+url.Values{"request": {id}}.Encode())
		return
	}
	o.issue(w, r, req, sess)
}

// issue stores a code for req and sess and sends it to the app.
func (o *OIDC) issue(w http.ResponseWriter, r *http.Request, req authRequest, sess session.Session) {
	code, err := o.newCode(r.Context(), req, sess.UserSub, sess.AuthTime)
	if err != nil {
		o.internalError(w, r, err)
		return
	}
	redirect(w, r, o.codeResponse(req, code))
}

// codeResponse is the redirect URI carrying code, state (when the request
// had one) and iss (RFC 6749 §4.1.2, RFC 9207).
func (o *OIDC) codeResponse(req authRequest, code string) string {
	resp := url.Values{"code": {code}, "iss": {o.issuer}}
	if req.State != "" {
		resp.Set("state", req.State)
	}
	return withQuery(req.RedirectURI, resp)
}

// needsLogin reports whether req needs a new passkey ceremony although sess
// is valid (PRD §5.4): a loopback redirect URI, prompt=login, an
// id_token_hint naming another user, or max_age seconds or more since the
// last ceremony. Any local program can listen on a loopback port, so a
// session alone must never send it a code (RFC 8252 §8.6, RFC 9700 §4.1);
// the user confirms on the login page, which names the client and the
// redirect host. auth_time has 1 s resolution, so treating "equal" as too
// old errs towards a new ceremony (OIDC Core asks for one once the elapsed
// time exceeds max_age).
func needsLogin(req authRequest, sess session.Session, now int64) bool {
	return rbac.IsLoopback(req.RedirectURI) || req.PromptLogin ||
		(req.HintSub != "" && req.HintSub != sess.UserSub) ||
		(req.MaxAge >= 0 && now-sess.AuthTime.Unix() >= int64(req.MaxAge))
}

// parseAuthRequest checks every parameter but client_id, redirect_uri and
// state, which the caller already has, and id_token_hint, which needs the
// store.
func (o *OIDC) parseAuthRequest(params url.Values) (authRequest, *authError) {
	// Request objects are not supported (PRD §5.4, OIDC Core §6.1, §6.2).
	if present(params, "request") {
		return authRequest{}, &authError{"request_not_supported", "request objects are not supported"}
	}
	if present(params, "request_uri") {
		return authRequest{}, &authError{"request_uri_not_supported", "request_uri is not supported"}
	}
	// RFC 6749 §3.1: parameters must not be included more than once.
	for _, name := range []string{
		"response_type", "scope", "nonce", "code_challenge", "code_challenge_method",
		"prompt", "max_age", "id_token_hint",
	} {
		if _, ok := single(params, name); !ok {
			return authRequest{}, &authError{"invalid_request", name + " must be sent at most once"}
		}
	}
	switch rt := params.Get("response_type"); rt {
	case "code":
	case "":
		return authRequest{}, &authError{"invalid_request", "response_type is required"}
	default:
		return authRequest{}, &authError{"unsupported_response_type", "only response_type=code is supported"}
	}
	req := authRequest{MaxAge: -1}
	var openid, profile bool
	for s := range strings.SplitSeq(params.Get("scope"), " ") {
		openid = openid || s == "openid"
		profile = profile || s == "profile"
	}
	if !openid {
		return authRequest{}, &authError{"invalid_scope", "scope must include openid"}
	}
	// Unknown scopes are ignored (PRD §5.4).
	req.Scope = "openid"
	if profile {
		req.Scope = "openid profile"
	}
	// PKCE S256 is required; plain is rejected (PRD §5.4, RFC 7636).
	if m := params.Get("code_challenge_method"); m != "S256" {
		return authRequest{}, &authError{"invalid_request", "code_challenge_method must be S256"}
	}
	req.CodeChallenge = params.Get("code_challenge")
	if !validChallenge(req.CodeChallenge) {
		return authRequest{}, &authError{"invalid_request", "code_challenge must be the base64url SHA-256 of the code verifier"}
	}
	req.Nonce = params.Get("nonce")
	if len(req.Nonce) > maxEchoed {
		return authRequest{}, &authError{"invalid_request", "nonce must be at most " + strconv.Itoa(maxEchoed) + " bytes"}
	}
	for p := range strings.SplitSeq(params.Get("prompt"), " ") {
		// Other values (consent, select_account, ...) are ignored.
		req.PromptNone = req.PromptNone || p == "none"
		req.PromptLogin = req.PromptLogin || p == "login"
	}
	if req.PromptNone && strings.TrimSpace(params.Get("prompt")) != "none" {
		return authRequest{}, &authError{"invalid_request", "prompt=none can't be combined with other values"}
	}
	if s := params.Get("max_age"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 0 || strings.TrimLeft(s, "0123456789") != "" {
			return authRequest{}, &authError{"invalid_request", "max_age must be a non-negative number of seconds"}
		}
		req.MaxAge = n
	}
	return req, nil
}

// authorizeParams returns the request's parameters: the query for GET, the
// form body for POST (OIDC Core §3.1.2.1; /logout too, RP-Initiated Logout
// §2). It reports false when they can't be read.
func authorizeParams(r *http.Request) (url.Values, bool) {
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			return nil, false
		}
		return r.PostForm, true
	}
	q, err := url.ParseQuery(r.URL.RawQuery)
	return q, err == nil
}

// single returns the value of a parameter that must not repeat (RFC 6749
// §3.1) and reports false if it is repeated. A parameter sent without a
// value counts as omitted.
func single(params url.Values, name string) (string, bool) {
	v := params[name]
	switch len(v) {
	case 0:
		return "", true
	case 1:
		return v[0], true
	}
	return "", false
}

// present reports whether any value of the parameter is non-empty.
func present(params url.Values, name string) bool {
	for _, v := range params[name] {
		if v != "" {
			return true
		}
	}
	return false
}

// validChallenge reports whether c can be an S256 code challenge: the
// unpadded base64url encoding of 32 bytes, so 43 characters (RFC 7636
// §4.2).
func validChallenge(c string) bool {
	if len(c) != 43 {
		return false
	}
	for i := range len(c) {
		switch b := c[i]; {
		case 'A' <= b && b <= 'Z', 'a' <= b && b <= 'z', '0' <= b && b <= '9', b == '-', b == '_':
		default:
			return false
		}
	}
	return true
}

// errorPage sends the browser to iam's error page (PRD §5.7) for reason.
func (o *OIDC) errorPage(w http.ResponseWriter, r *http.Request, reason string) {
	redirect(w, r, errorPageURL(reason))
}

// errorPageURL is iam's error page (PRD §5.7) for reason.
func errorPageURL(reason string) string {
	return "/error?" + url.Values{"reason": {reason}}.Encode()
}

// redirectError sends an error response to the app's redirect URI, with
// state when the request had one and always iss (RFC 9207).
func (o *OIDC) redirectError(w http.ResponseWriter, r *http.Request, redirectURI, state string, e authError) {
	resp := url.Values{"error": {e.code}, "error_description": {e.description}, "iss": {o.issuer}}
	if state != "" {
		resp.Set("state", state)
	}
	redirect(w, r, withQuery(redirectURI, resp))
}

// withQuery appends params to uri's query, keeping a registered query
// exactly as it is (OIDC Core §3.1.2.1 allows one).
func withQuery(uri string, params url.Values) string {
	sep := "?"
	if strings.Contains(uri, "?") {
		sep = "&"
		if strings.HasSuffix(uri, "?") || strings.HasSuffix(uri, "&") {
			sep = ""
		}
	}
	return uri + sep + params.Encode()
}

// redirect answers with a bare redirect: a Location header and no body
// (http.Redirect would add HTML). A POST gets 303 so the browser follows
// with GET.
func redirect(w http.ResponseWriter, r *http.Request, location string) {
	w.Header().Set("Location", location)
	code := http.StatusFound
	if r.Method == http.MethodPost {
		code = http.StatusSeeOther
	}
	w.WriteHeader(code)
}
