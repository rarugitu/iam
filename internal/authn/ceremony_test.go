package authn

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/rarugitu/iam/internal/authn/authntest"
)

const (
	testIssuer = "https://iam.example.com"
	testRPID   = "iam.example.com"
)

// testUser implements webauthn.User.
type testUser struct {
	sub, name string
	creds     []webauthn.Credential
}

func (u *testUser) WebAuthnID() []byte                         { return []byte(u.sub) }
func (u *testUser) WebAuthnName() string                       { return u.name }
func (u *testUser) WebAuthnDisplayName() string                { return u.name }
func (u *testUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

func newTestUser() *testUser {
	return &testUser{sub: "0192f0c4-7a8e-7d6b-9c3e-1f2a3b4c5d6e", name: "alice"}
}

// credParam is one pubKeyCredParams entry.
type credParam struct {
	Type string
	Alg  int
}

// clock is an injectable now.
type clock struct{ t time.Time }

func (c *clock) now() time.Time { return c.t }

func newCeremonies(t *testing.T) (*Ceremonies, *clock) {
	t.Helper()
	c, clk, _ := newCeremoniesLogged(t)
	return c, clk
}

// newCeremoniesLogged is newCeremonies that also returns what the store
// logs, as JSON lines.
func newCeremoniesLogged(t *testing.T) (*Ceremonies, *clock, *bytes.Buffer) {
	t.Helper()
	clk := &clock{t: time.Unix(1_800_000_000, 0)}
	logs := &bytes.Buffer{}
	c, err := NewCeremonies(testIssuer, clk.now, slog.New(slog.NewJSONHandler(logs, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return c, clk, logs
}

// browser is a cookie jar for one browser.
type browser struct{ cookies map[string]*http.Cookie }

func newBrowser() *browser { return &browser{cookies: map[string]*http.Cookie{}} }

func (b *browser) request() *http.Request {
	r := httptest.NewRequest(http.MethodPost, testIssuer+"/api/x", nil)
	for _, c := range b.cookies {
		r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
	return r
}

// store applies w's Set-Cookie headers and returns the ceremony cookie set.
func (b *browser) store(w *httptest.ResponseRecorder) *http.Cookie {
	var set *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
			continue
		}
		b.cookies[c.Name] = c
		if c.Name == CeremonyCookieName {
			set = c
		}
	}
	return set
}

func (b *browser) beginRegistration(t *testing.T, c *Ceremonies, u *testUser) *protocol.CredentialCreation {
	t.Helper()
	w := httptest.NewRecorder()
	opts, err := c.BeginRegistration(w, b.request(), u)
	if err != nil {
		t.Fatal(err)
	}
	b.store(w)
	return opts
}

func (b *browser) finishRegistration(c *Ceremonies, u *testUser, resp []byte) (*webauthn.Credential, error) {
	w := httptest.NewRecorder()
	cred, err := c.FinishRegistration(w, b.request(), u, resp)
	b.store(w)
	return cred, err
}

func (b *browser) beginLogin(t *testing.T, c *Ceremonies) *protocol.CredentialAssertion {
	t.Helper()
	w := httptest.NewRecorder()
	opts, err := c.BeginLogin(w, b.request())
	if err != nil {
		t.Fatal(err)
	}
	b.store(w)
	return opts
}

func (b *browser) finishLogin(c *Ceremonies, u *testUser, resp []byte) (webauthn.User, *webauthn.Credential, error) {
	w := httptest.NewRecorder()
	user, cred, err := c.FinishLogin(w, b.request(), resp, lookupIn(u))
	b.store(w)
	return user, cred, err
}

var errUnknownCredential = errors.New("unknown credential")

// lookupIn finds credentials among u's only.
func lookupIn(u *testUser) webauthn.DiscoverableUserHandler {
	return func(rawID, userHandle []byte) (webauthn.User, error) {
		if !bytes.Equal(userHandle, u.WebAuthnID()) {
			return nil, errUnknownCredential
		}
		for _, c := range u.creds {
			if bytes.Equal(c.ID, rawID) {
				return u, nil
			}
		}
		return nil, errUnknownCredential
	}
}

// register runs a full registration and adds the credential to u.
func register(t *testing.T, c *Ceremonies, u *testUser) *authntest.SoftKey {
	t.Helper()
	b := newBrowser()
	k := authntest.New(t, u.WebAuthnID())
	opts := b.beginRegistration(t, c, u)
	cred, err := b.finishRegistration(c, u, k.Create(t, opts, testIssuer))
	if err != nil {
		t.Fatalf("FinishRegistration: %v", err)
	}
	u.creds = append(u.creds, *cred)
	return k
}

func TestCeremonyOptions(t *testing.T) {
	c, _ := newCeremonies(t)
	u := newTestUser()
	register(t, c, u)

	b := newBrowser()
	w := httptest.NewRecorder()
	reg, err := c.BeginRegistration(w, b.request(), u)
	if err != nil {
		t.Fatal(err)
	}
	cookie := b.store(w)

	// Check the JSON the browser gets, not just the Go structs.
	var got struct {
		PublicKey struct {
			RP                     struct{ ID, Name string }
			User                   struct{ ID, Name, DisplayName string }
			PubKeyCredParams       []credParam
			Timeout                int
			Attestation            string
			ExcludeCredentials     []struct{ Type, ID string }
			AuthenticatorSelection struct {
				ResidentKey        string
				RequireResidentKey bool
				UserVerification   string
			}
		}
	}
	raw, _ := json.Marshal(reg)
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	pk := got.PublicKey
	if pk.RP.ID != testRPID {
		t.Errorf("rp.id = %q, want the issuer host %q", pk.RP.ID, testRPID)
	}
	if pk.User.Name != "alice" || pk.User.ID != b64([]byte(u.sub)) {
		t.Errorf("user = %+v", pk.User)
	}
	if !slices.ContainsFunc(pk.PubKeyCredParams, func(p credParam) bool {
		return p.Type == "public-key" && p.Alg == int(webauthncose.AlgES256)
	}) {
		t.Errorf("pubKeyCredParams %v lacks ES256 (-7)", pk.PubKeyCredParams)
	}
	if pk.Attestation != "none" {
		t.Errorf("attestation = %q, want none", pk.Attestation)
	}
	sel := pk.AuthenticatorSelection
	if sel.ResidentKey != "required" || !sel.RequireResidentKey || sel.UserVerification != "required" {
		t.Errorf("authenticatorSelection = %+v, want discoverable + UV required", sel)
	}
	if pk.Timeout != int(CeremonyTTL/time.Millisecond) {
		t.Errorf("timeout = %d ms", pk.Timeout)
	}
	if len(pk.ExcludeCredentials) != 1 || pk.ExcludeCredentials[0].ID != b64(u.creds[0].ID) {
		t.Errorf("excludeCredentials = %+v, want the user's passkey", pk.ExcludeCredentials)
	}

	if cookie == nil {
		t.Fatal("no ceremony cookie")
	}
	if !cookie.Secure || !cookie.HttpOnly || cookie.Path != "/" || cookie.Domain != "" ||
		cookie.SameSite != http.SameSiteLaxMode || cookie.MaxAge != 300 {
		t.Errorf("ceremony cookie = %+v, want __Host- attributes and Max-Age 300", cookie)
	}
	if len(cookie.Value) != 43 {
		t.Errorf("cookie value length %d, want 43 (32 bytes base64url)", len(cookie.Value))
	}

	w = httptest.NewRecorder()
	login, err := c.BeginLogin(w, b.request())
	if err != nil {
		t.Fatal(err)
	}
	if login.Response.RelyingPartyID != testRPID ||
		login.Response.UserVerification != protocol.VerificationRequired ||
		len(login.Response.AllowedCredentials) != 0 ||
		login.Response.Timeout != int(CeremonyTTL/time.Millisecond) {
		t.Errorf("login options = %+v, want usernameless with UV required", login.Response)
	}
}

func TestCeremonyNoExclusionsForNewUser(t *testing.T) {
	c, _ := newCeremonies(t)
	opts := newBrowser().beginRegistration(t, c, newTestUser())
	if n := len(opts.Response.CredentialExcludeList); n != 0 {
		t.Errorf("excludeCredentials has %d entries for a user without passkeys", n)
	}
}

func TestRegisterAndLogin(t *testing.T) {
	c, _ := newCeremonies(t)
	u := newTestUser()
	k := register(t, c, u)
	if !u.creds[0].Flags.UserVerified {
		t.Error("credential not marked user-verified")
	}

	b := newBrowser()
	opts := b.beginLogin(t, c)
	user, cred, err := b.finishLogin(c, u, k.Get(t, opts, testIssuer))
	if err != nil {
		t.Fatalf("FinishLogin: %v", err)
	}
	if user != u || !bytes.Equal(cred.ID, k.ID) {
		t.Errorf("logged in %v with %x, want %v with %x", user, cred.ID, u, k.ID)
	}
	if _, ok := b.cookies[CeremonyCookieName]; ok {
		t.Error("ceremony cookie not cleared after finish")
	}
	if c.len() != 0 {
		t.Errorf("%d ceremonies left after finishing", c.len())
	}
}

func TestCeremonyReuse(t *testing.T) {
	t.Run("registration", func(t *testing.T) {
		c, _ := newCeremonies(t)
		u := newTestUser()
		b := newBrowser()
		k := authntest.New(t, u.WebAuthnID())
		opts := b.beginRegistration(t, c, u)
		resp := k.Create(t, opts, testIssuer)
		cookie := b.cookies[CeremonyCookieName]
		if _, err := b.finishRegistration(c, u, resp); err != nil {
			t.Fatal(err)
		}
		// Replay with the cookie restored: the challenge is gone.
		b.cookies[CeremonyCookieName] = cookie
		if _, err := b.finishRegistration(c, u, resp); !errors.Is(err, ErrNoCeremony) {
			t.Errorf("replayed registration: err = %v, want ErrNoCeremony", err)
		}
	})
	t.Run("login", func(t *testing.T) {
		c, _ := newCeremonies(t)
		u := newTestUser()
		k := register(t, c, u)
		b := newBrowser()
		opts := b.beginLogin(t, c)
		resp := k.Get(t, opts, testIssuer)
		cookie := b.cookies[CeremonyCookieName]
		if _, _, err := b.finishLogin(c, u, resp); err != nil {
			t.Fatal(err)
		}
		b.cookies[CeremonyCookieName] = cookie
		if _, _, err := b.finishLogin(c, u, resp); !errors.Is(err, ErrNoCeremony) {
			t.Errorf("replayed login: err = %v, want ErrNoCeremony", err)
		}
	})
	t.Run("a failed finish uses the challenge up", func(t *testing.T) {
		c, _ := newCeremonies(t)
		u := newTestUser()
		k := register(t, c, u)
		b := newBrowser()
		opts := b.beginLogin(t, c)
		cookie := b.cookies[CeremonyCookieName]
		if _, _, err := b.finishLogin(c, u, []byte(`{}`)); !errors.Is(err, ErrCeremonyFailed) {
			t.Fatalf("garbage response: err = %v, want ErrCeremonyFailed", err)
		}
		b.cookies[CeremonyCookieName] = cookie
		if _, _, err := b.finishLogin(c, u, k.Get(t, opts, testIssuer)); !errors.Is(err, ErrNoCeremony) {
			t.Errorf("retry after failure: err = %v, want ErrNoCeremony", err)
		}
	})
}

func TestCeremonyExpiry(t *testing.T) {
	for _, tc := range []struct {
		name  string
		after time.Duration
		ok    bool
	}{
		{"just before 5 min", CeremonyTTL - time.Second, true},
		{"at 5 min", CeremonyTTL, false},
		{"after 5 min", CeremonyTTL + time.Hour, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c, clk := newCeremonies(t)
			u := newTestUser()
			k := register(t, c, u)
			b := newBrowser()
			opts := b.beginLogin(t, c)
			clk.t = clk.t.Add(tc.after)
			_, _, err := b.finishLogin(c, u, k.Get(t, opts, testIssuer))
			if tc.ok && err != nil {
				t.Errorf("err = %v, want success", err)
			}
			if !tc.ok && !errors.Is(err, ErrNoCeremony) {
				t.Errorf("err = %v, want ErrNoCeremony", err)
			}
		})
	}
	t.Run("expired ceremonies are swept", func(t *testing.T) {
		c, clk := newCeremonies(t)
		for range 5 {
			newBrowser().beginLogin(t, c)
		}
		clk.t = clk.t.Add(CeremonyTTL)
		newBrowser().beginLogin(t, c)
		if c.len() != 1 {
			t.Errorf("%d ceremonies stored, want only the live one", c.len())
		}
	})
}

func TestCeremonyCookieBinding(t *testing.T) {
	c, _ := newCeremonies(t)
	u := newTestUser()
	k := register(t, c, u)

	t.Run("no cookie", func(t *testing.T) {
		b := newBrowser()
		opts := b.beginLogin(t, c)
		resp := k.Get(t, opts, testIssuer)
		delete(b.cookies, CeremonyCookieName)
		if _, _, err := b.finishLogin(c, u, resp); !errors.Is(err, ErrNoCeremony) {
			t.Errorf("err = %v, want ErrNoCeremony", err)
		}
	})
	for _, bad := range []string{"", "x", b64(make([]byte, 32)), b64(make([]byte, 31)), b64(make([]byte, 32)) + "="} {
		t.Run("bad cookie "+bad, func(t *testing.T) {
			b := newBrowser()
			opts := b.beginLogin(t, c)
			resp := k.Get(t, opts, testIssuer)
			b.cookies[CeremonyCookieName] = &http.Cookie{Name: CeremonyCookieName, Value: bad}
			if _, _, err := b.finishLogin(c, u, resp); !errors.Is(err, ErrNoCeremony) {
				t.Errorf("err = %v, want ErrNoCeremony", err)
			}
		})
	}
	t.Run("challenge from another browser", func(t *testing.T) {
		// The attacker starts a ceremony and gets a victim to answer its
		// challenge: the response only verifies with the attacker's own
		// cookie, which the victim's browser doesn't have.
		attacker, victim := newBrowser(), newBrowser()
		opts := attacker.beginLogin(t, c)
		victim.beginLogin(t, c)
		_, _, err := victim.finishLogin(c, u, k.Get(t, opts, testIssuer))
		if !errors.Is(err, ErrCeremonyFailed) {
			t.Errorf("err = %v, want ErrCeremonyFailed (challenge mismatch)", err)
		}
	})
	t.Run("login cookie at registration finish", func(t *testing.T) {
		b := newBrowser()
		k2 := authntest.New(t, u.WebAuthnID())
		reg := b.beginRegistration(t, c, u)
		resp := k2.Create(t, reg, testIssuer)
		b.beginLogin(t, c) // replaces the browser's ceremony
		if _, err := b.finishRegistration(c, u, resp); !errors.Is(err, ErrNoCeremony) {
			t.Errorf("err = %v, want ErrNoCeremony", err)
		}
	})
	t.Run("registration cookie at login finish", func(t *testing.T) {
		b := newBrowser()
		opts := b.beginLogin(t, c)
		resp := k.Get(t, opts, testIssuer)
		b.beginRegistration(t, c, u)
		if _, _, err := b.finishLogin(c, u, resp); !errors.Is(err, ErrNoCeremony) {
			t.Errorf("err = %v, want ErrNoCeremony", err)
		}
	})
	t.Run("a new ceremony drops the browser's previous one", func(t *testing.T) {
		before := c.len()
		b := newBrowser()
		b.beginLogin(t, c)
		b.beginLogin(t, c)
		b.beginRegistration(t, c, u)
		if got := c.len(); got != before+1 {
			t.Errorf("stored %d ceremonies, want %d", got, before+1)
		}
	})
}

func TestCeremonyVerification(t *testing.T) {
	c, _ := newCeremonies(t)
	u := newTestUser()
	good := register(t, c, u)

	for _, tc := range []struct {
		name   string
		mutate func(k *authntest.SoftKey)
	}{
		{"wrong origin", func(k *authntest.SoftKey) { k.Origin = "https://evil.example.com" }},
		{"subdomain origin", func(k *authntest.SoftKey) { k.Origin = "https://evil.iam.example.com" }},
		{"http origin", func(k *authntest.SoftKey) { k.Origin = "http://iam.example.com" }},
		{"wrong RP ID", func(k *authntest.SoftKey) { k.RPID = "example.com" }},
		{"no user verification", func(k *authntest.SoftKey) { k.Flags = authntest.FlagUP }},
		{"no user presence", func(k *authntest.SoftKey) { k.Flags = authntest.FlagUV }},
		{"backup state without eligibility", func(k *authntest.SoftKey) { k.Flags |= authntest.FlagBS }},
		{"wrong client data type", func(k *authntest.SoftKey) { k.Typ = "webauthn.get" }},
		{"cross-origin iframe", func(k *authntest.SoftKey) { k.CrossOrigin = true }},
		{"cross-origin iframe with top origin", func(k *authntest.SoftKey) {
			k.CrossOrigin, k.TopOrigin = true, "https://evil.example.com"
		}},
	} {
		t.Run("registration: "+tc.name, func(t *testing.T) {
			k := authntest.New(t, u.WebAuthnID())
			tc.mutate(k)
			b := newBrowser()
			opts := b.beginRegistration(t, c, u)
			if _, err := b.finishRegistration(c, u, k.Create(t, opts, testIssuer)); !errors.Is(err, ErrCeremonyFailed) {
				t.Errorf("err = %v, want ErrCeremonyFailed", err)
			}
		})
		t.Run("login: "+tc.name, func(t *testing.T) {
			k := *good
			if tc.name == "wrong client data type" {
				k.Typ = "webauthn.create"
			} else {
				tc.mutate(&k)
			}
			// BS without BE is checked after the signature verified.
			want := ErrCeremonyFailed
			if tc.name == "backup state without eligibility" {
				want = ErrPasskeyRefused
			}
			b := newBrowser()
			opts := b.beginLogin(t, c)
			if _, _, err := b.finishLogin(c, u, k.Get(t, opts, testIssuer)); !errors.Is(err, want) {
				t.Errorf("err = %v, want %v", err, want)
			}
		})
	}
	t.Run("registration for another user", func(t *testing.T) {
		other := &testUser{sub: "0192f0c4-7a8e-7d6b-9c3e-000000000000", name: "mallory"}
		k := authntest.New(t, other.WebAuthnID())
		b := newBrowser()
		opts := b.beginRegistration(t, c, u)
		if _, err := b.finishRegistration(c, other, k.Create(t, opts, testIssuer)); !errors.Is(err, ErrCeremonyFailed) {
			t.Errorf("err = %v, want ErrCeremonyFailed", err)
		}
	})
	t.Run("unknown passkey", func(t *testing.T) {
		k := authntest.New(t, u.WebAuthnID())
		b := newBrowser()
		opts := b.beginLogin(t, c)
		_, _, err := b.finishLogin(c, u, k.Get(t, opts, testIssuer))
		if !errors.Is(err, ErrCeremonyFailed) || !errors.Is(err, errUnknownCredential) {
			t.Errorf("err = %v, want ErrCeremonyFailed wrapping the lookup error", err)
		}
	})
	t.Run("user handle of another user", func(t *testing.T) {
		// The lookup finds the credential's owner by credential ID alone;
		// the user handle the authenticator sends must still match.
		k := *good
		k.UserHandle = []byte("0192f0c4-7a8e-7d6b-9c3e-000000000000")
		b := newBrowser()
		opts := b.beginLogin(t, c)
		w := httptest.NewRecorder()
		byID := func(rawID, _ []byte) (webauthn.User, error) { return u, nil }
		if _, _, err := c.FinishLogin(w, b.request(), k.Get(t, opts, testIssuer), byID); !errors.Is(err, ErrCeremonyFailed) {
			t.Errorf("err = %v, want ErrCeremonyFailed", err)
		}
	})
	t.Run("credential not owned by the user found", func(t *testing.T) {
		// A lookup that returns a user who doesn't own the credential.
		k := authntest.New(t, u.WebAuthnID())
		b := newBrowser()
		opts := b.beginLogin(t, c)
		w := httptest.NewRecorder()
		anyone := func(rawID, _ []byte) (webauthn.User, error) { return u, nil }
		if _, _, err := c.FinishLogin(w, b.request(), k.Get(t, opts, testIssuer), anyone); !errors.Is(err, ErrCeremonyFailed) {
			t.Errorf("err = %v, want ErrCeremonyFailed", err)
		}
	})
	t.Run("signature by another key", func(t *testing.T) {
		k := *good
		k.Priv = authntest.New(t, nil).Priv
		b := newBrowser()
		opts := b.beginLogin(t, c)
		if _, _, err := b.finishLogin(c, u, k.Get(t, opts, testIssuer)); !errors.Is(err, ErrCeremonyFailed) {
			t.Errorf("err = %v, want ErrCeremonyFailed", err)
		}
	})
}

// Only an assertion that verified against the stored passkey for this
// ceremony is ErrPasskeyRefused (which callers may audit, PRD §5.8);
// everything else is ErrCeremonyFailed with no user, even when the lookup
// found the passkey's owner.
func TestCeremonyPasskeyRefused(t *testing.T) {
	c, _ := newCeremonies(t)
	u := newTestUser()
	good := register(t, c, u)

	t.Run("verified, backup eligibility changed", func(t *testing.T) {
		k := *good
		k.Flags |= authntest.FlagBE
		b := newBrowser()
		user, cred, err := b.finishLogin(c, u, k.Get(t, b.beginLogin(t, c), testIssuer))
		if !errors.Is(err, ErrPasskeyRefused) || errors.Is(err, ErrCeremonyFailed) {
			t.Errorf("err = %v, want ErrPasskeyRefused only", err)
		}
		if user != webauthn.User(u) || cred != nil {
			t.Errorf("got user %v, cred %v; want the owner and no credential", user, cred)
		}
	})
	for name, forge := range map[string]func(t *testing.T, k *authntest.SoftKey, b *browser) []byte{
		"wrong key, backup eligibility changed": func(t *testing.T, k *authntest.SoftKey, b *browser) []byte {
			k.Priv = authntest.New(t, nil).Priv
			k.Flags |= authntest.FlagBE
			return k.Get(t, b.beginLogin(t, c), testIssuer)
		},
		"earlier challenge, backup eligibility changed": func(t *testing.T, k *authntest.SoftKey, b *browser) []byte {
			k.Flags |= authntest.FlagBE
			old := k.Get(t, b.beginLogin(t, c), testIssuer)
			b.beginLogin(t, c)
			return old
		},
		"no user verification, backup eligibility changed": func(t *testing.T, k *authntest.SoftKey, b *browser) []byte {
			k.Flags = authntest.FlagUP | authntest.FlagBE
			return k.Get(t, b.beginLogin(t, c), testIssuer)
		},
		"wrong origin, backup eligibility changed": func(t *testing.T, k *authntest.SoftKey, b *browser) []byte {
			k.Origin = "https://evil.example.com"
			k.Flags |= authntest.FlagBE
			return k.Get(t, b.beginLogin(t, c), testIssuer)
		},
	} {
		t.Run(name, func(t *testing.T) {
			k := *good
			b := newBrowser()
			user, _, err := b.finishLogin(c, u, forge(t, &k, b))
			if !errors.Is(err, ErrCeremonyFailed) || errors.Is(err, ErrPasskeyRefused) {
				t.Errorf("err = %v, want ErrCeremonyFailed only", err)
			}
			if user != nil {
				t.Errorf("unverified assertion returned user %v", user)
			}
		})
	}
	t.Run("verified, user handle of another user", func(t *testing.T) {
		// The lookup returns u for any handle; the signature verifies, but
		// the handle doesn't name u.
		k := *good
		k.UserHandle = []byte("0192f0c4-7a8e-7d6b-9c3e-000000000000")
		k.Flags |= authntest.FlagBE
		b := newBrowser()
		opts := b.beginLogin(t, c)
		anyone := func(rawID, _ []byte) (webauthn.User, error) { return u, nil }
		user, _, err := c.FinishLogin(httptest.NewRecorder(), b.request(), k.Get(t, opts, testIssuer), anyone)
		if !errors.Is(err, ErrCeremonyFailed) || user != nil {
			t.Errorf("err = %v, user %v; want ErrCeremonyFailed and no user", err, user)
		}
	})
}

func TestCeremonySignCounter(t *testing.T) {
	// PRD §5.2: a counter of 0 is ignored; a decrease is reported for
	// logging but doesn't block the login.
	c, _ := newCeremonies(t)
	u := newTestUser()
	k := register(t, c, u)

	login := func() *webauthn.Credential {
		t.Helper()
		b := newBrowser()
		opts := b.beginLogin(t, c)
		_, cred, err := b.finishLogin(c, u, k.Get(t, opts, testIssuer))
		if err != nil {
			t.Fatalf("login: %v", err)
		}
		u.creds[0] = *cred
		return cred
	}
	if cred := login(); cred.Authenticator.CloneWarning || cred.Authenticator.SignCount != 0 {
		t.Errorf("counter 0: %+v, want no warning", cred.Authenticator)
	}
	k.Count = 9 // authData increments: sends 10
	if cred := login(); cred.Authenticator.CloneWarning || cred.Authenticator.SignCount != 10 {
		t.Errorf("counter 10: %+v", cred.Authenticator)
	}
	k.Count = 3 // sends 4 < 10
	if cred := login(); !cred.Authenticator.CloneWarning || cred.Authenticator.SignCount != 10 {
		t.Errorf("counter decrease: %+v, want CloneWarning, stored count kept, and success", cred.Authenticator)
	}
	u.creds[0].Authenticator.CloneWarning = false
	k.Count = 0 // a synced passkey after a counting one: sends 0
	if cred := login(); cred.Authenticator.CloneWarning || cred.Authenticator.SignCount != 10 {
		t.Errorf("counter 0 after 10: %+v, want ignored (no warning, count kept)", cred.Authenticator)
	}
}

func TestCeremonyFlood(t *testing.T) {
	c, _ := newCeremonies(t)
	u := newTestUser()
	k := register(t, c, u)

	first := newBrowser()
	firstOpts := first.beginLogin(t, c)
	var last *browser
	var lastOpts *protocol.CredentialAssertion
	for range MaxCeremonies + 100 {
		last = newBrowser()
		lastOpts = last.beginLogin(t, c)
	}
	if got := c.len(); got != MaxCeremonies {
		t.Errorf("stored %d ceremonies, want the cap %d", got, MaxCeremonies)
	}
	if len(c.byKey) != c.order.Len() {
		t.Errorf("index has %d entries, list %d", len(c.byKey), c.order.Len())
	}
	if _, _, err := first.finishLogin(c, u, k.Get(t, firstOpts, testIssuer)); !errors.Is(err, ErrNoCeremony) {
		t.Errorf("oldest ceremony: err = %v, want ErrNoCeremony (evicted)", err)
	}
	if _, _, err := last.finishLogin(c, u, k.Get(t, lastOpts, testIssuer)); err != nil {
		t.Errorf("newest ceremony: %v", err)
	}
}

// droppedLines returns the store's log lines about dropped ceremonies.
func droppedLines(t *testing.T, logs *bytes.Buffer) []map[string]any {
	t.Helper()
	var out []map[string]any
	dec := json.NewDecoder(bytes.NewReader(logs.Bytes()))
	for dec.More() {
		var line map[string]any
		if err := dec.Decode(&line); err != nil {
			t.Fatal(err)
		}
		if line["level"] == "WARN" && line["dropped"] != nil {
			out = append(out, line)
		}
	}
	return out
}

// TestCeremonyDropped: a ceremony a flood pushed out is reported as
// ErrCeremonyDropped (and is still ErrNoCeremony) for busyFor after the
// last drop, never with a usable ceremony; anything else stays
// ErrNoCeremony. Drops are logged at most once per busyFor.
func TestCeremonyDropped(t *testing.T) {
	flood := func(t *testing.T, c *Ceremonies, n int) {
		t.Helper()
		for range n {
			newBrowser().beginLogin(t, c) // no cookie kept: each start is a new entry
		}
	}
	t.Run("pushed out by a flood", func(t *testing.T) {
		c, clk, logs := newCeremoniesLogged(t)
		u := newTestUser()
		k := register(t, c, u)
		victim := newBrowser()
		opts := victim.beginLogin(t, c)
		clk.t = clk.t.Add(2 * time.Second)
		flood(t, c, MaxCeremonies+100) // drops the victim's, then 100 of the flood's own
		user, cred, err := victim.finishLogin(c, u, k.Get(t, opts, testIssuer))
		if !errors.Is(err, ErrCeremonyDropped) || !errors.Is(err, ErrNoCeremony) {
			t.Fatalf("err = %v, want ErrCeremonyDropped, which is ErrNoCeremony", err)
		}
		if user != nil || cred != nil {
			t.Fatal("a dropped ceremony returned a user or credential")
		}
		// A browser that never started one is told nothing about the flood.
		if _, _, err := newBrowser().finishLogin(c, u, k.Get(t, opts, testIssuer)); err != ErrNoCeremony {
			t.Errorf("no cookie: err = %v, want plain ErrNoCeremony", err)
		}
		// A ceremony still stored works as usual.
		fresh := newBrowser()
		freshOpts := fresh.beginLogin(t, c)
		if _, _, err := fresh.finishLogin(c, u, k.Get(t, freshOpts, testIssuer)); err != nil {
			t.Errorf("live ceremony during the flood: %v", err)
		}
		// One line at the first drop, none for the rest of the minute.
		lines := droppedLines(t, logs)
		if len(lines) != 1 || lines[0]["dropped"] != 1.0 || lines[0]["lasted"] != "2s" {
			t.Fatalf("log lines = %v, want one, dropped 1, lasted 2s", lines)
		}
		// A minute later the next drop logs what was dropped since.
		// (The live ceremony above freed a slot: the first start fills it.)
		clk.t = clk.t.Add(busyFor)
		flood(t, c, 2)
		lines = droppedLines(t, logs)
		if len(lines) != 2 || lines[1]["dropped"] != 102.0 || lines[1]["lasted"] != "1m0s" {
			t.Fatalf("log lines = %v, want a second one, dropped 102, lasted 1m0s", lines)
		}
	})
	t.Run("stored but unusable while busy", func(t *testing.T) {
		c, clk := newCeremonies(t)
		u := newTestUser()
		k := register(t, c, u)
		busy := func() { // as if a flood had just dropped a live ceremony
			c.mu.Lock()
			c.lastDrop = clk.t
			c.mu.Unlock()
		}
		// Of the other kind: a registration ceremony finished as a login.
		reg := newBrowser()
		creation := reg.beginRegistration(t, c, u)
		assertion := &protocol.CredentialAssertion{Response: protocol.PublicKeyCredentialRequestOptions{
			Challenge: creation.Response.Challenge, RelyingPartyID: testRPID}}
		busy()
		_, _, err := reg.finishLogin(c, u, k.Get(t, assertion, testIssuer))
		if !errors.Is(err, ErrNoCeremony) || errors.Is(err, ErrCeremonyDropped) {
			t.Errorf("other kind: err = %v, want plain ErrNoCeremony", err)
		}
		// Expired, with an answer that would otherwise verify.
		old := newBrowser()
		opts := old.beginLogin(t, c)
		clk.t = clk.t.Add(CeremonyTTL)
		busy()
		_, _, err = old.finishLogin(c, u, k.Get(t, opts, testIssuer))
		if !errors.Is(err, ErrNoCeremony) || errors.Is(err, ErrCeremonyDropped) {
			t.Errorf("expired: err = %v, want plain ErrNoCeremony", err)
		}
	})
	t.Run("restarting in the same browser drops nothing", func(t *testing.T) {
		c, _, logs := newCeremoniesLogged(t)
		u := newTestUser()
		b := newBrowser()
		b.beginLogin(t, c)
		b.beginLogin(t, c)
		b.beginRegistration(t, c, u)
		if c.dropped != 0 || !c.lastDrop.IsZero() || len(droppedLines(t, logs)) != 0 {
			t.Errorf("a browser replacing its own ceremony counted as a drop")
		}
	})
	t.Run("busy ends busyFor after the last drop", func(t *testing.T) {
		c, clk := newCeremonies(t)
		u := newTestUser()
		k := register(t, c, u)
		victim := newBrowser()
		opts := victim.beginLogin(t, c)
		flood(t, c, MaxCeremonies)
		clk.t = clk.t.Add(busyFor)
		_, _, err := victim.finishLogin(c, u, k.Get(t, opts, testIssuer))
		if !errors.Is(err, ErrNoCeremony) || errors.Is(err, ErrCeremonyDropped) {
			t.Fatalf("err = %v, want plain ErrNoCeremony", err)
		}
	})
	t.Run("expired ones swept, nothing dropped", func(t *testing.T) {
		c, clk, logs := newCeremoniesLogged(t)
		u := newTestUser()
		k := register(t, c, u)
		victim := newBrowser()
		opts := victim.beginLogin(t, c)
		flood(t, c, MaxCeremonies-1) // full, nothing dropped yet
		clk.t = clk.t.Add(CeremonyTTL)
		flood(t, c, 1) // sweeps every expired one: still nothing dropped
		_, _, err := victim.finishLogin(c, u, k.Get(t, opts, testIssuer))
		if !errors.Is(err, ErrNoCeremony) || errors.Is(err, ErrCeremonyDropped) {
			t.Fatalf("err = %v, want plain ErrNoCeremony", err)
		}
		if lines := droppedLines(t, logs); len(lines) != 0 {
			t.Fatalf("log lines = %v, want none", lines)
		}
	})
}

func TestNewCeremoniesOrigin(t *testing.T) {
	// A non-default port is part of the origin; the RP ID is the host alone.
	c, err := NewCeremonies("https://iam.example.com:8443", time.Now, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	u := newTestUser()
	b := newBrowser()
	opts := b.beginRegistration(t, c, u)
	if opts.Response.RelyingParty.ID != testRPID {
		t.Errorf("rp.id = %q", opts.Response.RelyingParty.ID)
	}
	k := authntest.New(t, u.WebAuthnID())
	if _, err := b.finishRegistration(c, u, k.Create(t, opts, "https://iam.example.com:8443")); err != nil {
		t.Errorf("origin with port: %v", err)
	}
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }
