package oidc

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/rbac"
)

// pendingID sends p to /authorize and returns the login page's request ID.
func (e *authEnv) pendingID(method string, p url.Values, sub string) string {
	e.t.Helper()
	loc := e.authorize(method, p, sub).Header().Get("Location")
	id, ok := strings.CutPrefix(loc, "/login?request=")
	if !ok || len(id) != 43 {
		e.t.Fatalf("Location = %q, want the login page", loc)
	}
	return id
}

func (e *authEnv) resume(id, sub string) string {
	e.t.Helper()
	loc, err := e.op.Resume(e.t.Context(), id, sub, e.now)
	if err != nil {
		e.t.Fatal(err)
	}
	return loc
}

// resumed checks that loc is the app's redirect URI base with a code, state
// st-123 and iss, and returns the stored code.
func (e *authEnv) resumed(loc, base string) codeRow {
	e.t.Helper()
	q := appLocation(e.t, loc, base)
	if len(q["code"]) != 1 || q.Has("error") || q.Get("state") != "st-123" {
		e.t.Fatalf("response = %v", q)
	}
	c, ok := e.code(q.Get("code"))
	if !ok {
		e.t.Fatal("code not stored")
	}
	if strings.Contains(e.logs.String(), q.Get("code")) {
		e.t.Error("code in the log")
	}
	return c
}

// PRD §5.3, §5.4, §7: after the login page's passkey ceremony, the pending
// request gets a code for whoever signed in, at that ceremony's auth_time.
// The ceremony is newer than the request, so prompt=login, max_age and an
// id_token_hint naming someone else don't ask again; and the ID is single
// use.
func TestResume(t *testing.T) {
	e := newAuthEnv(t)
	e.signIn(aliceSub)
	e.now = e.now.Add(100 * time.Second) // alice signed in 100 s ago
	hintBob := e.signIDToken(bobSub, nil, "", issuer, "JWT", e.now.Add(10*time.Minute))
	cases := []struct {
		name string
		sub  string // whose session /authorize sees; "" for none
		edit func(url.Values)
		base string
	}{
		{"no session", "", func(url.Values) {}, appCB},
		{"prompt=login", aliceSub, func(p url.Values) { p.Set("prompt", "login") }, appCB},
		{"max_age=0", aliceSub, func(p url.Values) { p.Set("max_age", "0") }, appCB},
		{"max_age=100", aliceSub, func(p url.Values) { p.Set("max_age", "100") }, appCB},
		{"hint for another user", aliceSub, func(p url.Values) { p.Set("id_token_hint", hintBob) }, appCB},
		{"prompt=login, max_age=0 and hint", aliceSub, func(p url.Values) {
			p.Set("prompt", "login")
			p.Set("max_age", "0")
			p.Set("id_token_hint", hintBob)
		}, appCB},
		{"profile, registered query", "", func(p url.Values) {
			p.Set("scope", "openid profile")
			p.Set("redirect_uri", appQueryCB)
		}, appQueryCB},
		{"loopback port kept", "", func(p url.Values) { p.Set("redirect_uri", "http://127.0.0.1:53187/cb") }, "http://127.0.0.1:53187/cb"},
	}
	for _, method := range methods {
		for _, c := range cases {
			t.Run(method+" "+c.name, func(t *testing.T) {
				p := params()
				c.edit(p)
				id := e.pendingID(method, p, c.sub)
				requested := e.now
				e.now = e.now.Add(30 * time.Second) // the ceremony takes a while
				defer func() { e.now = requested }()
				before := e.count(`SELECT count(*) FROM auth_codes`)

				got := e.resumed(e.resume(id, aliceSub), c.base)
				scope := "openid"
				if p.Get("scope") == "openid profile" {
					scope = "openid profile"
				}
				want := codeRow{"app", c.base, aliceSub, scope, "n-456", challenge, e.now.Unix(), e.now.Add(CodeTTL).Unix()}
				if got != want {
					t.Errorf("stored %+v, want %+v", got, want)
				}
				// Single use: a second login with the same ID gets the
				// error page and no code.
				if loc := e.resume(id, aliceSub); loc != "/error?reason=expired" {
					t.Errorf("second resume: %q", loc)
				}
				if n := e.count(`SELECT count(*) FROM auth_codes`); n != before+1 {
					t.Errorf("%d codes stored, want 1", n-before)
				}
			})
		}
	}
}

// A ceremony for another user than the session's gets that user's code:
// the app checks sub (PRD §5.4).
func TestResumeOtherUser(t *testing.T) {
	e := newAuthEnv(t)
	e.signIn(aliceSub)
	p := params()
	p.Set("prompt", "login")
	id := e.pendingID(http.MethodGet, p, aliceSub)
	if c := e.resumed(e.resume(id, bobSub), appCB); c.sub != bobSub || c.authTime != e.now.Unix() {
		t.Errorf("code for %s at %d, want bob at %d", c.sub, c.authTime, e.now.Unix())
	}
}

// Unknown, expired and evicted IDs, and registrations an admin removed
// while the user signed in, end on the error page without a code
// (PRD §5.4: never redirect to an unverified URI).
func TestResumeRefused(t *testing.T) {
	e := newAuthEnv(t)
	by := audit.Actor{ID: audit.ActorCLI}
	write := func(fn func(tx *audit.Tx) error) {
		t.Helper()
		if err := e.log.Write(t.Context(), e.s, fn); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		name string
		id   func() string // runs /authorize and whatever happens before the login ends
		want string
	}{
		{"unknown", func() string { return "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" }, "/error?reason=expired"},
		{"empty", func() string { return "" }, "/error?reason=expired"},
		{"expired", func() string {
			id := e.pendingID(http.MethodGet, params(), "")
			e.now = e.now.Add(PendingTTL)
			return id
		}, "/error?reason=expired"},
		{"almost expired", func() string {
			id := e.pendingID(http.MethodGet, params(), "")
			e.now = e.now.Add(PendingTTL - time.Second)
			return id
		}, "code"},
		{"evicted", func() string {
			id := e.pendingID(http.MethodGet, params(), "")
			for range MaxPending {
				e.op.pending.add(authRequest{})
			}
			return id
		}, "/error?reason=expired"},
		{"redirect URI removed", func() string {
			p := params()
			p.Set("redirect_uri", appQueryCB)
			id := e.pendingID(http.MethodGet, p, "")
			write(func(tx *audit.Tx) error {
				return rbac.RemoveRedirectURI(t.Context(), tx, by, "app", rbac.KindLogin, appQueryCB)
			})
			return id
		}, "/error?reason=redirect_uri"},
		{"loopback URI removed", func() string {
			p := params()
			p.Set("redirect_uri", "http://127.0.0.1:4000/cb")
			id := e.pendingID(http.MethodGet, p, "")
			write(func(tx *audit.Tx) error {
				return rbac.RemoveRedirectURI(t.Context(), tx, by, "app", rbac.KindLogin, loopbackCB)
			})
			return id
		}, "/error?reason=redirect_uri"},
		{"client deleted", func() string {
			p := params()
			p.Set("client_id", "other")
			p.Set("redirect_uri", otherCB)
			id := e.pendingID(http.MethodGet, p, "")
			write(func(tx *audit.Tx) error { return rbac.DeleteClient(t.Context(), tx, by, "other") })
			return id
		}, "/error?reason=client"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			before := e.count(`SELECT count(*) FROM auth_codes`)
			id := c.id()
			loc := e.resume(id, aliceSub)
			if c.want == "code" {
				e.resumed(loc, appCB)
				return
			}
			if loc != c.want {
				t.Errorf("Location = %q, want %q", loc, c.want)
			}
			if n := e.count(`SELECT count(*) FROM auth_codes`); n != before {
				t.Errorf("%d codes stored", n-before)
			}
		})
	}
}
