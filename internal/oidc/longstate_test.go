package oidc

import (
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// longValue is a value of n bytes shaped like the state app libraries
// send (base64url data), with characters that need escaping mixed in.
func longValue(n int) string {
	const alphabet = "CfDJ8abcXYZ0129-_.~ %&=+/?#"
	var b strings.Builder
	for i := range n {
		b.WriteByte(alphabet[i%len(alphabet)])
	}
	return b.String()
}

// PRD §5.4, RFC 6749 §4.1.1: state comes back unchanged and nonce goes into
// the code (for the ID token), up to maxEchoed bytes each, whether the code
// is issued at once or after the login page.
func TestAuthorizeLongState(t *testing.T) {
	cases := []struct {
		name         string
		state, nonce string
	}{
		{"2,000-byte state", longValue(2000), "n-456"},
		{"state and nonce at the cap", longValue(maxEchoed), longValue(maxEchoed)},
	}
	for _, method := range methods {
		for _, c := range cases {
			t.Run(method+" "+c.name, func(t *testing.T) {
				e := newAuthEnv(t)
				e.signIn(aliceSub)
				p := params()
				p.Set("state", c.state)
				p.Set("nonce", c.nonce)
				check := func(q url.Values) {
					t.Helper()
					if q.Has("error") || len(q["state"]) != 1 || q.Get("state") != c.state {
						t.Fatalf("state changed or missing: error=%q, state %d bytes", q.Get("error"), len(q.Get("state")))
					}
					row, ok := e.code(q.Get("code"))
					if !ok || row.nonce != c.nonce {
						t.Errorf("stored nonce: %d bytes, want %d", len(row.nonce), len(c.nonce))
					}
				}

				// Direct code for a signed-in user.
				check(appResponse(t, e.authorize(method, p, aliceSub), appCB))

				// Code after the login page.
				id := e.pendingID(method, p, "")
				check(appLocation(t, e.resume(id, aliceSub), appCB))
			})
		}
	}
}

// PRD §5.3: /logout passes a long state back to the app, directly with a
// matching hint and through the confirmation page without one.
func TestLogoutLongState(t *testing.T) {
	long := longValue(2000)
	wantApp := logoutCB + "?" + url.Values{"state": {long}}.Encode()
	for _, method := range methods {
		t.Run(method+" with hint", func(t *testing.T) {
			e := newLogoutEnv(t)
			e.signIn(aliceSub)
			p := e.logoutParams(aliceSub)
			p.Set("state", long)
			if got := e.logout(method, p, aliceSub).Header().Get("Location"); got != wantApp {
				t.Errorf("Location = %.80q…, want the app with the state", got)
			}
		})
		t.Run(method+" without session", func(t *testing.T) {
			e := newLogoutEnv(t)
			p := e.logoutParams("")
			p.Set("state", long)
			w := e.logout(method, p, "")
			if method == http.MethodPost {
				// No cookie: repeated as a GET with the same parameters.
				loc := w.Header().Get("Location")
				q, err := url.ParseQuery(strings.TrimPrefix(loc, "/logout?"))
				if err != nil || q.Get("state") != long {
					t.Fatalf("Location = %.80q…, want /logout with the state", loc)
				}
				w = e.logout(http.MethodGet, q, "")
			}
			if got := w.Header().Get("Location"); got != wantApp {
				t.Errorf("Location = %.80q…, want the app with the state", got)
			}
		})
		t.Run(method+" via the confirmation page", func(t *testing.T) {
			e := newLogoutEnv(t)
			e.signIn(aliceSub)
			p := e.logoutParams("")
			p.Set("state", long)
			loc := e.logout(method, p, aliceSub).Header().Get("Location")
			rest, ok := strings.CutPrefix(loc, ConfirmLogoutPath+"?")
			q, err := url.ParseQuery(rest)
			if !ok || err != nil || q.Get("state") != long {
				t.Fatalf("Location = %.80q…, want the confirmation page with the state", loc)
			}
			got, err := e.op.PostLogoutRedirect(t.Context(), q.Get("client_id"), q.Get("post_logout_redirect_uri"), q.Get("state"))
			if err != nil || got != wantApp {
				t.Errorf("PostLogoutRedirect = %.80q…, %v; want the app with the state", got, err)
			}
		})
	}
	e := newLogoutEnv(t)
	if got, _ := e.op.PostLogoutRedirect(t.Context(), "app", logoutCB, longValue(maxEchoed)); !strings.HasPrefix(got, logoutCB+"?state=") {
		t.Errorf("state at the cap refused: %q", got)
	}
}

// bigRequest is the largest request /authorize accepts: a 2 KB redirect
// URI and state and nonce at the cap.
func bigRequest() authRequest {
	return authRequest{
		ClientID:      "app",
		RedirectURI:   "https://app.example.com/" + strings.Repeat("c", 2048-len("https://app.example.com/")),
		State:         longValue(maxEchoed),
		Nonce:         longValue(maxEchoed),
		Scope:         "openid profile",
		CodeChallenge: challenge,
		HintSub:       aliceSub,
	}
}

// PRD §6: large entries are bounded by MaxPendingBytes, not just by count;
// the oldest are evicted first and the byte count follows adds and takes.
func TestPendingStoreBytes(t *testing.T) {
	p := newPendingStore(func() time.Time { return t0 }, slog.New(slog.DiscardHandler))
	big := bigRequest()
	first := p.add(big, anyBrowser)
	size := p.size()
	if size < 10_000 {
		t.Fatalf("entry size %d, want at least the strings' 10 KB", size)
	}
	var last string
	for range MaxPending {
		last = p.add(big, anyBrowser)
	}
	if got := p.size(); got > MaxPendingBytes || got <= MaxPendingBytes-size {
		t.Errorf("size = %d, want within one entry below %d", got, MaxPendingBytes)
	}
	if n := p.len(); n != MaxPendingBytes/size || n*size != p.size() {
		t.Errorf("len = %d, size = %d, entry = %d", n, p.size(), size)
	}
	if _, ok := p.take(first, anyBrowser); ok {
		t.Error("oldest entry not evicted")
	}
	before := p.size()
	if req, ok := p.take(last, anyBrowser); !ok || req.State != big.State || req.Nonce != big.Nonce {
		t.Error("newest entry missing or changed")
	}
	if got := p.size(); got != before-size {
		t.Errorf("take: size %d → %d, want −%d", before, got, size)
	}
	// Small entries make room by evicting large ones, oldest first.
	for range MaxPending {
		p.add(authRequest{}, anyBrowser)
	}
	if n := p.len(); n != MaxPending {
		t.Errorf("len = %d, want %d", n, MaxPending)
	}
	if got, want := p.size(), MaxPending*entrySize(last, authRequest{}); got != want {
		t.Errorf("size = %d, want %d once only small entries are left", got, want)
	}
}

// A flood of large /authorize requests without a session stays within the
// byte cap (PRD §6), long before the count cap.
func TestAuthorizeFloodBytes(t *testing.T) {
	e := newAuthEnv(t)
	p := params()
	p.Set("state", longValue(maxEchoed))
	p.Set("nonce", longValue(maxEchoed))
	for range MaxPendingBytes / (2 * maxEchoed) {
		loc := e.authorize(http.MethodGet, p, "").Header().Get("Location")
		if !strings.HasPrefix(loc, "/login?request=") {
			t.Fatalf("Location = %q", loc)
		}
	}
	if got := e.op.pending.size(); got > MaxPendingBytes || got <= MaxPendingBytes-3*maxEchoed {
		t.Errorf("pending holds %d bytes, want just under the cap %d", got, MaxPendingBytes)
	}
	if got := e.op.pending.len(); got >= MaxPending {
		t.Errorf("pending = %d entries: the count cap, not the byte cap, applied", got)
	}
}
