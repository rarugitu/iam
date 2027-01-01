# Integrating an app with iam

iam is a standard OpenID Connect provider with one flow: the **authorization code flow with PKCE (S256)** for **public clients**. Point a stock OIDC library at the discovery URL, verify the JWTs locally with the published keys, and read the `roles` claim. This page describes what iam does today. The spec is [PRD §5.3–§5.6 and §8](../prd/prd-iam.md).

Examples use `https://iam.example.com` as the issuer, `https://app.example.com` as the app and `myapp` as its `client_id`.

## Checklist

1. An iam admin registers the client (`client_id`, redirect URIs, post-logout redirect URIs, roles) and grants roles to users.
2. Configure your library with the issuer, the `client_id`, **no client secret**, PKCE S256 and scope `openid` (add `profile` if your library insists; it changes nothing).
3. On the callback, check `state`, then exchange the code, then verify the ID token, including `nonce`.
4. Your API accepts only access tokens: check `typ`, `iss`, `aud`, `exp` and the signature.
5. Renew before the 10-minute tokens expire with `prompt=none`, and check the new ID token's `sub`; there are no refresh tokens.
6. Sign out through the `end_session_endpoint` with `id_token_hint` and a registered `post_logout_redirect_uri`.

## Discovery

```
https://iam.example.com/.well-known/openid-configuration
```

| Field | Value |
|---|---|
| `authorization_endpoint` | `https://iam.example.com/authorize` (GET and POST) |
| `token_endpoint` | `https://iam.example.com/token` |
| `userinfo_endpoint` | `https://iam.example.com/userinfo` (GET and POST) |
| `jwks_uri` | `https://iam.example.com/jwks.json` |
| `end_session_endpoint` | `https://iam.example.com/logout` (GET and POST) |
| `scopes_supported` | `openid`, `profile` |
| `response_types_supported` / `response_modes_supported` | `code` / `query` |
| `grant_types_supported` | `authorization_code` |
| `code_challenge_methods_supported` | `S256` |
| `token_endpoint_auth_methods_supported` | `none` |
| `id_token_signing_alg_values_supported` | `RS256` |
| `subject_types_supported` | `public` |
| `claims_supported` | `sub`, `iss`, `aud`, `exp`, `iat`, `auth_time`, `nonce`, `preferred_username`, `roles` |
| `authorization_response_iss_parameter_supported` | `true` |
| `request_uri_parameter_supported` | `false` |

Discovery, `/jwks.json`, `/token` and `/userinfo` send `Access-Control-Allow-Origin: *` (no credentials), so a single-page app can call them from the browser. Only `/userinfo` answers a CORS preflight, so keep browser calls to `/token` a "simple" request: a form-encoded POST without an `Authorization` header or custom headers.

There are no refresh tokens, client secrets, client credentials, implicit or hybrid flows, request objects, token revocation or introspection, back-channel logout, dynamic registration or consent screen.

## Registering a client

Clients are registered by an admin in iam's admin UI. The CLI has no client commands; for users it has only `iam admin create <username>` (a new user with role `admin` on `iam`) and `iam admin reenroll <username>`.

1. Sign in to `https://iam.example.com/admin` with a passkey of a user who has role `admin` on client `iam`.
2. **Clients and roles** → *New client's client_id* → **Create client**. The `client_id` is 1–64 characters of lowercase `a-z 0-9 . _ -`. It is the `aud` of every token the app gets and the namespace of its roles, and it **can't be renamed** later. `iam` is reserved.
3. Open the client and add:
   - **Redirect URIs**: where iam sends the browser after sign-in.
   - **Post-logout redirect URIs**: where iam may send the browser after sign-out.
   - **Roles**: flat role names, same character rule as `client_id`.
4. **Users** → open a user → *Role to grant* → pick `<role> on myapp` → **Grant role**.

**One client per app.** The app's frontend and its own API share one `client_id`, so its tokens carry that `aud` and only that app's roles. APIs shared by several clients aren't supported.

### Redirect URI rules

- **Exact string match**, including path, trailing slash and query. A registered query string is kept, and iam appends `code`, `state` and `iss` to it.
- `https://` only, with a lowercase scheme and host, no user info, no fragment, no wildcard.
- **Loopback exception** (RFC 8252 §7.3): `http://127.0.0.1`, `http://[::1]` and (discouraged, RFC 8252 §8.3) `http://localhost` redirect URIs match **any port**: registering `http://127.0.0.1/callback` allows `http://127.0.0.1:53117/callback`. Post-logout URIs never get the any-port rule; they always match exactly.
- An unknown `client_id`, or a `redirect_uri` that doesn't match, shows iam's error page. iam never redirects to an unregistered URI, not even to report the error.

### Native apps and local development

Loopback redirect URIs are for native apps and developer machines. **Put them on a separate dev or native client** (for example `myapp-dev` or `myapp-cli`) with its own roles, never on the production client. Any program on a user's machine can listen on a loopback port, and tokens for a client carry that client's `aud` and roles, so a production API would accept tokens obtained through a loopback URI. With a separate client, the production API rejects them on `aud`.

Because iam can't tell which program listens on the port, a request with a loopback `redirect_uri` **always runs a passkey ceremony**, even when the browser already has an iam session (as if it sent `prompt=login`). The login page shows the `client_id` and the redirect host (for example `127.0.0.1:53117`) and asks the user to continue only if they just started that program. So:

- There is **no SSO and no silent renewal** for loopback URIs: `prompt=none` always returns `login_required`. Plan for one passkey prompt per sign-in.
- Requests with an `https` redirect URI keep SSO and silent renewal as described below.

**`https` on a loopback host is not a loopback URI.** An `https` redirect URI whose host is `localhost`, `127.0.0.1` or `[::1]` (for example `https://localhost:8443/cb` for a local dev server with a certificate) is an ordinary `https` URI: it matches **exactly**, port included, and gets **SSO and silent renewal** with no passkey prompt. Any program that can listen on that port on a signed-in user's machine could then receive codes, so register such URIs **only on dev clients**, never on a production client.

## Signing in: authorization code + PKCE

### 1. Authorization request

Redirect the browser to the `authorization_endpoint` (GET with a query string, or a form POST):

- **Redirect the current tab.** Don't open the sign-in in a new tab or a pop-up. Users can install iam as an app, and Chrome on the desktop opens a link to an installed app's pages in the app's window instead of a new tab. A sign-in started that way would finish in iam's window, not in your app (see [iam as an installed app](#iam-as-an-installed-app)).
- **Native apps** open it in an in-app browser tab (Android Custom Tabs, `ASWebAuthenticationSession` on Apple platforms), as RFC 8252 §6 recommends, never in a web view.

| Parameter | |
|---|---|
| `response_type` | `code` (the only value) |
| `client_id` | your `client_id` |
| `redirect_uri` | a registered redirect URI |
| `scope` | must contain `openid`; `profile` is granted when asked for and changes nothing; other scopes are ignored |
| `code_challenge` | `BASE64URL(SHA256(code_verifier))`, 43 characters |
| `code_challenge_method` | `S256` (**required**; `plain` or a missing challenge is an error) |
| `state` | recommended; returned unchanged; at most 4096 bytes |
| `nonce` | recommended; copied into the ID token; at most 4096 bytes |
| `prompt` | optional: `none` (silent renewal, see below; always `login_required` for a loopback `redirect_uri`) or `login` (always run a new passkey ceremony); other values are ignored; `none` combined with any other value is `invalid_request` |
| `max_age` | optional: seconds; if the user's last passkey ceremony is at least this old, they sign in again |
| `id_token_hint` | optional: a previous ID token; if it names a different user than the browser's iam session, iam asks for a new login (`login_required` with `prompt=none`). A hint iam can't verify (bad signature, a key no longer published) is ignored. **It doesn't guarantee the user:** whoever signs in at the new login gets the code, so check `sub` yourself (see Callback) |

The `code_verifier` is 43–128 characters of `A-Z a-z 0-9 - . _ ~`. Generate it from a CSPRNG (most libraries do this for you) and keep it with `state` and `nonce` until the callback.

`request` gets `request_not_supported` and `request_uri` gets `request_uri_not_supported`. A repeated `client_id` or `redirect_uri` shows iam's error page; any other repeated parameter is `invalid_request` (a repeated or over-long `state` is not echoed back). `claims`, `login_hint`, `acr_values`, `display` and `ui_locales` are ignored (see [Page language](#page-language)).

There is no consent screen. A browser with a valid iam session is sent straight back with a code. Otherwise the user signs in with a passkey (no username to type), on a page that shows your `client_id` and redirect host and says why it asks: no iam session in this browser, or your app asked for a new sign-in; a user with only one passkey is first asked to add a second one and can choose to continue (not when the request has `max_age`). The login page keeps the request for 10 minutes, only in memory and only for the browser that started it: after that, after an iam restart, or when it was evicted under load, the user sees an iam error page and starts again from your app.

### 2. Callback

iam redirects to `redirect_uri` with the response in the **query string**:

```
https://app.example.com/callback?code=…&state=…&iss=https%3A%2F%2Fiam.example.com
```

or, on an error, `error`, `error_description`, `state` and `iss`. Error codes: `invalid_request`, `invalid_scope`, `unsupported_response_type`, `request_not_supported`, `request_uri_not_supported`, `login_required` (only with `prompt=none`).

**Your app must:**

- Check that `state` equals the value you stored for this browser. iam returns it unchanged and does not validate it; protecting your callback against CSRF is your job. Use `state`, `nonce` and `code_verifier` once: delete them when the callback arrives.
- Check that `iss` equals the issuer (RFC 9207), if your library supports it.
- Handle `error`: `login_required` means "sign in interactively"; the others are bugs in your request.
- Exchange the code at once: it is valid for **60 seconds** and **one use**.
- Keep the code out of logs and referrers: send `Referrer-Policy: no-referrer` on the callback page (or redirect away from it at once) and drop `code` and `state` from the URL and history.
- After a renewal or a forced re-login, check that the new ID token's `sub` is the user your app has signed in. If it differs, someone else signed in to iam in this browser: treat it as a user switch, not a renewal.

### 3. Token request

```
POST /token
Content-Type: application/x-www-form-urlencoded

grant_type=authorization_code&code=…&redirect_uri=…&client_id=myapp&code_verifier=…
```

There is no client authentication: send `client_id` in the body and no secret and no `Authorization` header (`token_endpoint_auth_method` `none`). `redirect_uri` must be the exact string you sent to `/authorize`.

Response (`Cache-Control: no-store`):

```json
{
  "access_token": "eyJ…",
  "token_type": "Bearer",
  "expires_in": 600,
  "id_token": "eyJ…",
  "scope": "openid profile"
}
```

There is no `refresh_token`. Errors are `400` with `invalid_request`, `invalid_grant` (unknown, used, expired or mismatched code, wrong `code_verifier`, or a user who is no longer active) or `unsupported_grant_type`. A well-formed request deletes the code before checking it, so after `invalid_grant` the code is gone: start a new authorization request.

## Tokens

Both tokens are JWTs signed with **RS256** (RSA-2048) and carry `kid` in the header. Both live **10 minutes**.

### ID token (for the app that signed the user in)

Header: `alg: RS256`, `kid`. Claims:

| Claim | |
|---|---|
| `iss` | the issuer |
| `sub` | the user's permanent ID (a UUID). **Key your users on `sub`.** |
| `aud` | your `client_id` (a single string) |
| `exp`, `iat` | unix seconds; `exp` is `iat` + 600 |
| `auth_time` | when the user last completed a passkey ceremony |
| `nonce` | the `nonce` you sent, only when you sent one |
| `preferred_username` | the username: lowercase, unique, never changes; always sent, display only |
| `roles` | the user's roles **on your client only**, e.g. `["editor", "reader"]`; `[]` when none |

**Your app must** verify the signature with the JWKS key named by `kid`, `iss`, `aud` (equal to your `client_id`), `exp`, and that `nonce` equals the value you stored. iam copies `nonce` but doesn't check it; replay protection is your job.

### Access token (for your API)

An RFC 9068 JWT. Header: `typ: at+jwt`, `alg: RS256`, `kid`. Claims: `iss`, `sub`, `aud` (your `client_id`), `client_id`, `exp`, `iat`, `jti`, `scope`, `preferred_username`, `roles` (same rules as the ID token).

**Your API must check `typ`, `iss`, `aud` and `exp`**, plus the signature. The `typ` check matters: an ID token for the same client has the same `iss`, `aud` and `exp` and the same signing key, so without it your API would accept an ID token as an access token. Most OIDC libraries' ID-token verifiers don't check `typ` (see the Go example below). Accept `at+jwt` (and `application/at+jwt`, RFC 9068 §4).

Apps verify tokens locally: iam is not on your API's per-request path. Map `roles` to your own rules; there are no permission strings, scopes per API, or role inheritance.

### Roles and user changes

- Role grants and revocations apply from the **next token** (at most 10 minutes later).
- Disabling or deleting a user ends their iam sessions and stops new tokens at once, and removing one of a user's passkeys ends their sessions in every other browser (§5.2), but tokens already issued stay valid until they expire (≤ 10 minutes). There is no revocation or introspection.

### Keys (`/jwks.json`)

- `Cache-Control: public, max-age=3600`.
- Keys rotate automatically every 90 days. A new key is published at least 24 hours before it signs and stays published at least 24 hours after it stops, so a cache of up to an hour always holds the key a new token names.
- After an emergency rotation (`iam keys rotate --emergency`, for a compromised key) the new key signs at once and the old keys disappear. **When a token names a `kid` you don't have, refetch the JWKS** before rejecting it, and **rate-limit that refetch yourself**: iam has no rate limiting and runs as one replica, so an API that refetches on every bad bearer token lets anyone drive traffic to iam. go-oidc's remote key set refetches on every failed check, without a limit.
- Libraries that cache keys without expiry (go-oidc does) keep trusting a compromised key after an emergency rotation. Restart your APIs, or rebuild their verifiers, after `iam keys rotate --emergency`.

### Userinfo

`GET` or `POST /userinfo` with the access token as `Authorization: Bearer <token>`, or as `access_token` in a form-encoded POST body (never in the query string). It returns:

```json
{"sub": "…", "preferred_username": "alice", "roles": ["reader"]}
```

`roles` here are the user's **current** roles on the token's client. The token must be an access token (an ID token gets `401`), and the user must still be active (`401 invalid_token` otherwise). Responses are `no-store`. You don't need userinfo: the tokens already carry the same claims.

## Silent renewal (`prompt=none`)

Tokens last 10 minutes and there are no refresh tokens. To renew, run a new authorization request with `prompt=none` (new `state`, `nonce` and PKCE pair, ideally `id_token_hint` with the current ID token) before the tokens expire:

- With a valid iam session for an active user, iam redirects at once with a new `code`. Exchange it as usual.
- Without one, iam redirects with `error=login_required`. Sign the user in again interactively.
- A loopback `redirect_uri` always gets `error=login_required` (see [Native apps and local development](#native-apps-and-local-development)).
- With `id_token_hint` naming a different user than the iam session (someone else signed in to iam in this browser), iam answers `login_required`.

`/authorize` always answers with a bare redirect, never an HTML page, so `prompt=none` works in a **hidden iframe** even though iam's pages can't be framed (`frame-ancestors 'none'`). In the iframe:

- Your callback page hands the `code` (or error) to the parent window with `postMessage` to your own origin, and the parent checks `event.origin` and `event.source` before using it.
- Your callback page should allow framing only by your own origin (`frame-ancestors 'self'`).
- A wrong `client_id` or `redirect_uri` redirects to iam's error page, which the browser refuses to show in a frame, so the parent hears nothing. Give up after a timeout.

The iam session lasts until **8 hours** without activity or **7 days** in total. Every renewal counts as activity, so an open app tab keeps the session alive up to the 7-day limit.

### The same-site rule

A hidden iframe only gets iam's session cookie (`SameSite=Lax`) on a **same-site** request. Every browser app that renews in an iframe must share iam's registrable domain: `app.example.com` and `iam.example.com` work; `app.example.org` doesn't (Safari and Firefox also block or partition cross-site cookies). Apps on another domain renew with a full-page redirect to `/authorize?prompt=none`, or keep tokens in a backend-for-frontend.

### Outages

iam runs as one replica, so a deploy or restart makes it unavailable for a few seconds (under 10 s when it restarts on its node; a move to another node adds the volume's attach time, often 10–60 s on cloud disks), and longer after a node failure. **Retry a failed renewal** (network error or 5xx, with backoff, while the current tokens are still valid) before signing the user out. A `login_required` answer is final; don't retry it.

## Signing out

Redirect the browser (GET, or a form POST) to the `end_session_endpoint`, in the current tab, as for sign-in:

```
https://iam.example.com/logout?id_token_hint=…&post_logout_redirect_uri=https%3A%2F%2Fapp.example.com%2Fsigned-out&state=…
```

| Parameter | |
|---|---|
| `id_token_hint` | the user's ID token; an **expired** one is fine as long as its signature verifies, that is while its key is still published (keys are deleted 24 h after their successor starts signing, at once after an emergency rotation) |
| `client_id` | optional; it must agree with the hint's `aud` when both are sent |
| `post_logout_redirect_uri` | must exactly match a post-logout redirect URI registered for the client (no any-port rule) |
| `state` | optional; appended to `post_logout_redirect_uri` unchanged |

- If `id_token_hint` names the user of the browser's iam session, iam ends the session at once and redirects to `post_logout_redirect_uri` with `state`.
- Without a matching hint (missing, unverifiable, another user's), iam asks the user to confirm first. This stops other sites from signing users out.
- If the browser has no iam session any more, iam redirects at once, without asking.
- iam ends on its own "signed out" page instead of your URI when the URI isn't registered for the client, no client can be determined, `client_id` disagrees with the hint's `aud`, `state` is over 4096 bytes, or a parameter is repeated.

Logout ends the **iam session only**. Clear your app's own session yourself. Other apps signed in through the same iam session keep their tokens until they next renew (≤ 10 minutes), when `prompt=none` returns `login_required`. There is no back-channel or front-channel logout.

## Page language

iam's pages, the sign-in page, the second-passkey prompt, the logout confirmation, the signed-out page and the error pages included, are in English or Polish. Each page load takes the first language in the user's browser preferences that iam supports, and English when none is. There is no language switch, and nothing your app sends changes it: `ui_locales` is ignored. The protocol is the same in either language: parameters, redirects, error codes and tokens don't change.

## Linking to iam

To let users manage their passkeys, link to iam's address, `https://iam.example.com/`. A signed-in user lands on **My passkeys**, where they can add, rename and remove passkeys. Anyone else lands on the sign-in page, and after signing in goes to My passkeys too. iam has no link back to your app.

Users can also sign out of iam itself with **Sign out** in iam's top bar. Your app learns of it the same way as above: at its next renewal, `prompt=none` returns `login_required`.

## iam as an installed app

Users can install iam from their browser as a standalone app: on a phone's home screen, or as an app window on a desktop. It is the same web UI, and nothing in the protocol changes. What it means for your app:

- **Start sign-in and logout by redirecting your own tab**, as above. Chrome on the desktop (from version 139) opens a link that would open a new tab in the installed app's window instead, if the link is inside the app's pages. On Android, links from other apps can open in the installed app. Same-tab navigations, redirects and silent renewal in a hidden iframe are never affected. Only the user can turn this off, in the app's settings.
- **iPhone and iPad** never open links in a Home Screen app, so your sign-in always runs in Safari, another browser or your native app's `ASWebAuthenticationSession`. A Home Screen iam app keeps its own cookies, so being signed in there doesn't sign anyone in to your app, and signing out there doesn't sign them out of it.
- iam's service worker shows an offline page when an iam page can't load. It never handles `/authorize`, `/token`, `/userinfo`, `/logout`, discovery, `/jwks.json` or the API, so your requests reach iam exactly as before.

## Re-authentication

- `prompt=login` always runs a new passkey ceremony, even with a valid iam session.
- `max_age=<seconds>` runs one when the last ceremony was at least that long ago.

Check `auth_time` in the new ID token. These are the only re-authentication controls; there is no app-defined step-up.

## Example: Go with `go-oidc` and `x/oauth2`

A web app with `github.com/coreos/go-oidc/v3` and `golang.org/x/oauth2`. Error handling and the session store are shortened.

```go
ctx := context.Background()
provider, err := oidc.NewProvider(ctx, "https://iam.example.com") // reads discovery
if err != nil { log.Fatal(err) }

conf := oauth2.Config{
	ClientID:    "myapp", // no ClientSecret: public client
	Endpoint:    provider.Endpoint(),
	RedirectURL: "https://app.example.com/callback",
	Scopes:      []string{oidc.ScopeOpenID},
}
conf.Endpoint.AuthStyle = oauth2.AuthStyleInParams // client_id in the body, no Basic auth
idVerifier := provider.Verifier(&oidc.Config{ClientID: "myapp"})

// GET /login
state, nonce, verifier := oauth2.GenerateVerifier(), oauth2.GenerateVerifier(), oauth2.GenerateVerifier()
// store state, nonce and verifier in the user's (cookie) session, then:
http.Redirect(w, r, conf.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)), http.StatusFound)

// GET /callback (send Referrer-Policy: no-referrer; delete saved state, nonce and verifier now)
if r.URL.Query().Get("state") != saved.State { /* 400 */ }
if r.URL.Query().Get("iss") != "https://iam.example.com" { /* 400 */ }
if e := r.URL.Query().Get("error"); e != "" { /* login_required: sign in interactively */ }
tok, err := conf.Exchange(ctx, r.URL.Query().Get("code"), oauth2.VerifierOption(saved.Verifier))
rawID, _ := tok.Extra("id_token").(string)
idToken, err := idVerifier.Verify(ctx, rawID) // signature, iss, aud, exp
if idToken.Nonce != saved.Nonce { /* 400 */ }
var claims struct {
	Username string   `json:"preferred_username"`
	Roles    []string `json:"roles"`
}
err = idToken.Claims(&claims) // key the user on idToken.Subject
// on a renewal: if idToken.Subject differs from the signed-in user, treat it as a user switch
```

In the app's API, verify access tokens with the same verifier **and** the `typ` header. go-oidc doesn't check `typ`, but after `Verify` succeeds the header is the signed one:

```go
// accessToken verifies a bearer access token (RFC 9068): signature, iss, aud, exp and typ.
func accessToken(ctx context.Context, v *oidc.IDTokenVerifier, raw string) (*oidc.IDToken, error) {
	t, err := v.Verify(ctx, raw)
	if err != nil {
		return nil, err
	}
	b, err := base64.RawURLEncoding.DecodeString(strings.SplitN(raw, ".", 2)[0])
	if err != nil {
		return nil, err
	}
	var h struct{ Typ string `json:"typ"` }
	if err := json.Unmarshal(b, &h); err != nil {
		return nil, err
	}
	if h.Typ != "at+jwt" && h.Typ != "application/at+jwt" {
		return nil, errors.New("not an access token")
	}
	return t, nil
}
```

`provider.Verifier` keeps a remote key set that refetches `/jwks.json` when a check fails, without a rate limit: put your own limit in front of it in an API that takes bearer tokens from the internet (see Keys).

For silent renewal, add `oauth2.SetAuthURLParam("prompt", "none")` and `oauth2.SetAuthURLParam("id_token_hint", rawID)` to `AuthCodeURL`. For logout, read the endpoint from discovery and redirect to it with the parameters above:

```go
var meta struct{ EndSession string `json:"end_session_endpoint"` }
err = provider.Claims(&meta)
logoutState := oauth2.GenerateVerifier() // store it; check it on /signed-out
q := url.Values{"id_token_hint": {rawID}, "post_logout_redirect_uri": {"https://app.example.com/signed-out"}, "state": {logoutState}}
http.Redirect(w, r, meta.EndSession+"?"+q.Encode(), http.StatusFound)
```
