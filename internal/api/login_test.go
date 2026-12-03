package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/authn"
	"github.com/rarugitu/iam/internal/authn/authntest"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/session"
)

type loginBegin struct {
	Options protocol.CredentialAssertion `json:"options"`
}

// loginBegin starts a login ceremony in this browser.
func (b *browser) loginBegin() *protocol.CredentialAssertion {
	b.e.t.Helper()
	w := b.post(b.e.api.LoginBegin, "/api/login/begin", map[string]any{})
	if w.Code != http.StatusOK {
		b.e.t.Fatalf("login begin: %d %s", w.Code, w.Body)
	}
	var resp loginBegin
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		b.e.t.Fatal(err)
	}
	return &resp.Options
}

func (b *browser) loginFinish(credential []byte) *httptest.ResponseRecorder {
	b.e.t.Helper()
	return b.post(b.e.api.LoginFinish, "/api/login/finish",
		map[string]any{"credential": json.RawMessage(credential)})
}

// login runs begin and finish with k and returns the finish response.
func (b *browser) login(k *authntest.SoftKey) *httptest.ResponseRecorder {
	b.e.t.Helper()
	return b.loginFinish(k.Get(b.e.t, b.loginBegin(), testIssuer))
}

// enrolled creates and enrolls a user, signed in in the returned browser.
func (e *testEnv) enrolled(name string) (string, *authntest.SoftKey, *browser) {
	e.t.Helper()
	sub, token := e.invite(name)
	k := authntest.New(e.t, []byte(sub))
	b := e.browser()
	b.enroll(token, k)
	return sub, k, b
}

func (e *testEnv) passkeyID(credID []byte) int64 {
	e.t.Helper()
	return int64(e.count(`SELECT id FROM passkeys WHERE credential_id = ?`, credID))
}

func (e *testEnv) audited(actor, action, target, details string) int {
	e.t.Helper()
	return e.count(`SELECT count(*) FROM audit_log WHERE actor = ? AND action = ? AND target = ? AND details = ?
		AND client_ip = '192.0.2.1:1234'`, actor, action, target, details)
}

func TestLogin(t *testing.T) {
	e := newTestEnv(t)
	alice, k, _ := e.enrolled("alice")
	b := e.browser()

	opts := b.loginBegin()
	pk := opts.Response
	if pk.RelyingPartyID != "iam.example.com" || len(pk.AllowedCredentials) != 0 ||
		pk.UserVerification != protocol.VerificationRequired || len(pk.Challenge) < 16 {
		t.Errorf("options: rp %q allow %d uv %q challenge %d bytes",
			pk.RelyingPartyID, len(pk.AllowedCredentials), pk.UserVerification, len(pk.Challenge))
	}
	if _, ok := b.cookies[authn.CeremonyCookieName]; !ok {
		t.Fatal("no ceremony cookie")
	}

	w := b.loginFinish(k.Get(t, opts, testIssuer))
	if w.Code != http.StatusNoContent {
		t.Fatalf("finish: %d %s", w.Code, w.Body)
	}
	var sc *http.Cookie
	for _, c := range w.Result().Cookies() {
		if c.Name == session.CookieName {
			sc = c
		}
	}
	if sc == nil || !sc.Secure || !sc.HttpOnly || sc.SameSite != http.SameSiteLaxMode || sc.Path != "/" {
		t.Fatalf("session cookie = %+v", sc)
	}
	if _, ok := b.cookies[authn.CeremonyCookieName]; ok {
		t.Error("ceremony cookie not cleared")
	}
	if !b.signedIn(alice) {
		t.Error("not signed in after login")
	}
	if n := e.count(`SELECT count(*) FROM sessions WHERE user_sub = ?`, alice); n != 2 {
		t.Errorf("alice has %d sessions, want 2 (enrollment browser + this one)", n)
	}
	details := "passkey=" + itoa(e.passkeyID(k.ID))
	if n := e.audited(alice, "login.succeeded", alice, details); n != 1 {
		t.Errorf("login not audited with the user as actor, %s and the client address", details)
	}

	// The ceremony is single-use: replaying the response fails.
	if w := b.loginFinish(k.Get(t, opts, testIssuer)); w.Code != http.StatusBadRequest || errorMessage(t, w) != msgStartAgain {
		t.Errorf("replayed finish: %d %s", w.Code, w.Body)
	}
}

// Every login issues a new session ID and ends the session the browser
// presented, even another user's (PRD §5.3).
func TestLoginNewSessionID(t *testing.T) {
	e := newTestEnv(t)
	alice, ka, b := e.enrolled("alice")
	bob, kb, _ := e.enrolled("bob")
	before := b.cookies[session.CookieName].Value

	if w := b.login(ka); w.Code != http.StatusNoContent {
		t.Fatalf("login: %d %s", w.Code, w.Body)
	}
	after := b.cookies[session.CookieName].Value
	if after == before {
		t.Fatal("login kept the session ID")
	}
	if n := e.count(`SELECT count(*) FROM sessions WHERE user_sub = ?`, alice); n != 1 {
		t.Errorf("alice has %d sessions, want 1: the presented one must end", n)
	}
	if n := e.audited(alice, "session.ended", alice, "reason=signin count=1"); n != 1 {
		t.Error("replaced session not audited as reason=signin")
	}

	if w := b.login(kb); w.Code != http.StatusNoContent {
		t.Fatalf("bob login: %d %s", w.Code, w.Body)
	}
	if !b.signedIn(bob) || e.count(`SELECT count(*) FROM sessions WHERE user_sub = ?`, alice) != 0 {
		t.Error("bob's login in alice's browser left alice's session alive")
	}
	if n := e.audited(bob, "session.ended", alice, "reason=signin count=1"); n != 1 {
		t.Error("alice's session not audited as ended by bob's sign-in")
	}

	// A stale or garbage session cookie doesn't stop a login.
	b.cookies[session.CookieName].Value = "garbage"
	if w := b.login(kb); w.Code != http.StatusNoContent || !b.signedIn(bob) {
		t.Errorf("login with a garbage session cookie: %d %s", w.Code, w.Body)
	}
}

// PRD §5.2: a sign counter of 0 is ignored, a decreasing non-zero counter
// is logged and not blocked, and the stored counter never goes down.
func TestLoginSignCounter(t *testing.T) {
	e := newTestEnv(t)
	alice, k, _ := e.enrolled("alice")
	stored := func() int {
		return e.count(`SELECT sign_count FROM passkeys WHERE user_sub = ?`, alice)
	}
	login := func(count uint32) {
		t.Helper()
		k.Count = count // the soft key sends count+1, or 0 for 0
		if w := e.browser().login(k); w.Code != http.StatusNoContent {
			t.Fatalf("login with counter after %d: %d %s", count, w.Code, w.Body)
		}
	}
	login(0)
	if n := stored(); n != 0 {
		t.Errorf("counter 0: stored %d", n)
	}
	login(9)
	if n := stored(); n != 10 {
		t.Errorf("counter 10: stored %d", n)
	}
	if strings.Contains(e.logs.String(), "sign counter did not increase") {
		t.Error("increasing counter logged as a decrease")
	}
	login(3) // sends 4 < 10: logged, not blocked
	if n := stored(); n != 10 {
		t.Errorf("after decrease: stored %d, want 10", n)
	}
	if !strings.Contains(e.logs.String(), "sign counter did not increase") {
		t.Error("decreasing counter not logged")
	}
	before := strings.Count(e.logs.String(), "sign counter did not increase")
	login(0) // a synced passkey after a counting one
	if n := stored(); n != 10 {
		t.Errorf("counter 0 after 10: stored %d, want 10", n)
	}
	if strings.Count(e.logs.String(), "sign counter did not increase") != before {
		t.Error("counter 0 logged as a decrease")
	}
	if n := e.count(`SELECT count(*) FROM audit_log WHERE action = 'login.succeeded' AND target = ?`, alice); n != 4 {
		t.Errorf("%d successful logins audited, want 4", n)
	}
}

// Disabled and invited users are refused after their passkey verifies, and
// the refusal is audited (PRD §5.1, §5.8).
func TestLoginInactiveUser(t *testing.T) {
	for _, status := range []string{rbac.StatusDisabled, rbac.StatusInvited} {
		t.Run(status, func(t *testing.T) {
			e := newTestEnv(t)
			alice, k, _ := e.enrolled("alice")
			e.write(func(ctx context.Context, tx *audit.Tx) error {
				if status == rbac.StatusDisabled {
					return rbac.DisableUser(ctx, tx, cli, alice)
				}
				// Not reachable through the lifecycle (an invited user has no
				// passkey); defence in depth.
				_, err := tx.ExecContext(ctx, `UPDATE users SET status = 'invited' WHERE sub = ?`, alice)
				return err
			})
			sessions := e.count(`SELECT count(*) FROM sessions`)
			b := e.browser()
			w := b.login(k)
			if w.Code != http.StatusForbidden || errorMessage(t, w) != msgNotActive {
				t.Errorf("login: %d %s", w.Code, w.Body)
			}
			if _, ok := b.cookies[session.CookieName]; ok {
				t.Error("session cookie set")
			}
			if n := e.count(`SELECT count(*) FROM sessions`); n != sessions {
				t.Errorf("refused login created %d sessions", n-sessions)
			}
			details := "reason=" + status + " passkey=" + itoa(e.passkeyID(k.ID))
			if n := e.audited(alice, "login.failed", alice, details); n != 1 {
				t.Errorf("refusal not audited as %s", details)
			}
			if n := e.count(`SELECT count(*) FROM audit_log WHERE action = 'login.succeeded'`); n != 0 {
				t.Error("login.succeeded audited")
			}
		})
	}
}

// A registered passkey whose assertion fails verification is refused and
// audited with actor system (PRD §5.8).
func TestLoginRejectedPasskey(t *testing.T) {
	cases := map[string]func(t *testing.T, k *authntest.SoftKey){
		"no user verification": func(_ *testing.T, k *authntest.SoftKey) { k.Flags = authntest.FlagUP },
		"wrong origin":         func(_ *testing.T, k *authntest.SoftKey) { k.Origin = "https://evil.example.com" },
		"wrong rp id":          func(_ *testing.T, k *authntest.SoftKey) { k.RPID = "evil.example.com" },
		"cross-origin iframe": func(_ *testing.T, k *authntest.SoftKey) {
			k.CrossOrigin, k.TopOrigin = true, "https://evil.example.com"
		},
		"create instead of get": func(_ *testing.T, k *authntest.SoftKey) { k.Typ = "webauthn.create" },
		"backup eligibility changed": func(_ *testing.T, k *authntest.SoftKey) {
			k.Flags |= authntest.FlagBE
		},
		"wrong private key": func(t *testing.T, k *authntest.SoftKey) {
			k.Priv = authntest.New(t, nil).Priv
		},
	}
	for name, spoil := range cases {
		t.Run(name, func(t *testing.T) {
			e := newTestEnv(t)
			alice, k, _ := e.enrolled("alice")
			spoil(t, k)
			b := e.browser()
			w := b.login(k)
			if w.Code != http.StatusBadRequest || errorMessage(t, w) != msgLoginRejected {
				t.Errorf("login: %d %s", w.Code, w.Body)
			}
			if _, ok := b.cookies[session.CookieName]; ok {
				t.Error("session cookie set")
			}
			if n := e.audited(audit.ActorSystem, "login.failed", alice, "reason=rejected"); n != 1 {
				t.Error("rejected passkey not audited as login.failed by system")
			}
			if n := e.count(`SELECT count(*) FROM audit_log WHERE action = 'login.succeeded'`); n != 0 {
				t.Error("login.succeeded audited")
			}
		})
	}
}

// Unknown passkeys are refused with the rejected message and go to slog
// only: unauthenticated requests can't add audit entries (PRD §5.8).
func TestLoginUnknownPasskey(t *testing.T) {
	e := newTestEnv(t)
	alice, k, _ := e.enrolled("alice")
	bob, kb, _ := e.enrolled("bob")
	deleted, kd, _ := e.enrolled("dave")
	e.write(func(ctx context.Context, tx *audit.Tx) error { return rbac.DeleteUser(ctx, tx, cli, deleted) })

	stranger := authntest.New(t, []byte(alice)) // never registered
	otherHandle := *k
	otherHandle.UserHandle = []byte(bob) // alice's passkey claiming to be bob's
	noHandle := *kb
	noHandle.UserHandle = nil
	cases := map[string]*authntest.SoftKey{
		"never registered":         stranger,
		"user handle of another":   &otherHandle,
		"no user handle":           &noHandle,
		"user deleted":             kd,
		"handle not a user handle": {Priv: k.Priv, ID: k.ID, UserHandle: []byte("x"), Flags: k.Flags},
	}
	for name, key := range cases {
		t.Run(name, func(t *testing.T) {
			entries := e.count(`SELECT count(*) FROM audit_log`)
			logs := strings.Count(e.logs.String(), `"msg":"login with unknown passkey rejected"`)
			b := e.browser()
			w := b.login(key)
			if w.Code != http.StatusBadRequest || errorMessage(t, w) != msgLoginRejected {
				t.Errorf("login: %d %s", w.Code, w.Body)
			}
			if _, ok := b.cookies[session.CookieName]; ok {
				t.Error("session cookie set")
			}
			if n := e.count(`SELECT count(*) FROM audit_log`); n != entries {
				t.Errorf("unknown passkey added %d audit entries", n-entries)
			}
			if strings.Count(e.logs.String(), `"msg":"login with unknown passkey rejected"`) != logs+1 {
				t.Error("unknown passkey not logged to slog")
			}
		})
	}
}

// The ceremony must be a live login ceremony started in this browser (PRD
// §5.2).
func TestLoginCeremony(t *testing.T) {
	e := newTestEnv(t)
	alice, k, _ := e.enrolled("alice")

	t.Run("no ceremony", func(t *testing.T) {
		opts := e.browser().loginBegin()
		w := e.browser().loginFinish(k.Get(t, opts, testIssuer)) // another browser
		if w.Code != http.StatusBadRequest || errorMessage(t, w) != msgStartAgain {
			t.Errorf("finish in another browser: %d %s", w.Code, w.Body)
		}
	})
	t.Run("expired", func(t *testing.T) {
		b := e.browser()
		opts := b.loginBegin()
		e.clock = e.clock.Add(authn.CeremonyTTL)
		if w := b.loginFinish(k.Get(t, opts, testIssuer)); w.Code != http.StatusBadRequest || errorMessage(t, w) != msgStartAgain {
			t.Errorf("finish after %v: %d %s", authn.CeremonyTTL, w.Code, w.Body)
		}
	})
	t.Run("registration ceremony", func(t *testing.T) {
		b := e.browser()
		_, resp := b.begin(e.issue(alice)) // a re-enroll ceremony in b
		if resp == nil {
			t.Fatal("enroll begin failed")
		}
		assertion := &protocol.CredentialAssertion{Response: protocol.PublicKeyCredentialRequestOptions{
			Challenge: resp.Options.Response.Challenge, RelyingPartyID: "iam.example.com"}}
		if w := b.loginFinish(k.Get(t, assertion, testIssuer)); w.Code != http.StatusBadRequest || errorMessage(t, w) != msgStartAgain {
			t.Errorf("login finish on a registration ceremony: %d %s", w.Code, w.Body)
		}
	})
	if n := e.count(`SELECT count(*) FROM audit_log WHERE action LIKE 'login.%'`); n != 0 {
		t.Errorf("%d login entries audited for ceremony failures", n)
	}
	if n := e.count(`SELECT count(*) FROM sessions WHERE user_sub = ?`, alice); n != 1 {
		t.Errorf("alice has %d sessions, want only the enrollment one", n)
	}
}

func TestLoginBadRequests(t *testing.T) {
	e := newTestEnv(t)
	b := e.browser()
	b.loginBegin()
	for name, tc := range map[string]struct {
		body string
		ct   string
		want int
	}{
		"not json":           {`{"credential":`, "application/json", http.StatusBadRequest},
		"unknown field":      {`{"credential":{},"user":"alice"}`, "application/json", http.StatusBadRequest},
		"wrong type":         {`{"credential":{}}`, "text/plain", http.StatusUnsupportedMediaType},
		"garbage credential": {`{"credential":{"id":"x"}}`, "application/json", http.StatusBadRequest},
	} {
		t.Run(name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, testIssuer+"/api/login/finish", strings.NewReader(tc.body))
			r.Header.Set("Content-Type", tc.ct)
			w := httptest.NewRecorder()
			e.api.LoginFinish(w, r)
			if w.Code != tc.want {
				t.Errorf("%d %s, want %d", w.Code, w.Body, tc.want)
			}
		})
	}
	if n := e.count(`SELECT count(*) FROM audit_log`); n != 0 {
		t.Errorf("%d audit entries for bad requests", n)
	}
}

// Login rechecks the passkey and the user inside the write transaction:
// the read before the ceremony may be stale.
func TestLoginRechecksInTransaction(t *testing.T) {
	e := newTestEnv(t)
	alice, k, _ := e.enrolled("alice")
	bob, _, _ := e.enrolled("bob")
	cred := &webauthn.Credential{ID: k.ID}
	cred.Authenticator.SignCount = 5
	login := func(sub string) error {
		return e.log.Write(t.Context(), e.store, func(tx *audit.Tx) error {
			return authn.Login(t.Context(), tx, "192.0.2.1:1234", sub, cred)
		})
	}
	if err := login(bob); err != authn.ErrUnknownPasskey {
		t.Errorf("alice's passkey as bob's: %v", err)
	}
	if err := login(alice); err != nil {
		t.Fatal(err)
	}
	// An older, lower count arriving later doesn't lower the stored one.
	cred.Authenticator.SignCount = 3
	if err := login(alice); err != nil {
		t.Fatal(err)
	}
	if n := e.count(`SELECT sign_count FROM passkeys WHERE credential_id = ?`, k.ID); n != 5 {
		t.Errorf("stored count %d, want 5", n)
	}
	e.write(func(ctx context.Context, tx *audit.Tx) error {
		_, err := tx.ExecContext(ctx, `DELETE FROM passkeys WHERE credential_id = ?`, k.ID)
		return err
	})
	if err := login(alice); err != authn.ErrUnknownPasskey {
		t.Errorf("removed passkey: %v", err)
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
