package api

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/authn"
	"github.com/rarugitu/iam/internal/authn/authntest"
	"github.com/rarugitu/iam/internal/keys"
	"github.com/rarugitu/iam/internal/oidc"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/session"
	"github.com/rarugitu/iam/internal/store"
)

const testIssuer = "https://iam.example.com"

var cli = audit.Actor{ID: audit.ActorCLI}

type testEnv struct {
	t      *testing.T
	store  *store.Store
	log    *audit.Log
	api    *API
	op     *oidc.OIDC
	logs   *bytes.Buffer
	clock  time.Time
	step   time.Duration // added to clock after every read of it
	mu     sync.Mutex    // guards clock while handlers run concurrently
	tokens []string      // every link token and session ID issued, for the log check
}

func newTestEnv(t *testing.T) *testEnv {
	t.Helper()
	s, err := store.Open(t.Context(), filepath.Join(t.TempDir(), "iam.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	e := &testEnv{t: t, store: s, logs: &bytes.Buffer{}, clock: time.Unix(1_800_000_000, 0)}
	now := func() time.Time {
		e.mu.Lock()
		defer e.mu.Unlock()
		t := e.clock
		e.clock = e.clock.Add(e.step)
		return t
	}
	logger := slog.New(slog.NewJSONHandler(e.logs, nil))
	e.log, err = audit.New(bytes.Repeat([]byte{7}, 32), logger, now)
	if err != nil {
		t.Fatal(err)
	}
	c, err := authn.NewCeremonies(testIssuer, now, logger)
	if err != nil {
		t.Fatal(err)
	}
	// A real OIDC, so logins resume real pending authorization requests.
	k, err := keys.New(bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	e.op, err = oidc.New(testIssuer, s, k, e.log, logger, now)
	if err != nil {
		t.Fatal(err)
	}
	e.api = New(testIssuer, s, e.log, c, logger, now, Pending{Resume: e.op.Resume, Hold: e.op.Hold, Continue: e.op.Continue, LoginInfo: e.op.LoginInfo}, e.op.PostLogoutRedirect)
	t.Cleanup(func() {
		// PRD §6: logs never contain link tokens or session IDs.
		for _, tok := range e.tokens {
			if strings.Contains(e.logs.String(), tok) {
				t.Errorf("a link token or session ID appears in the logs")
			}
		}
	})
	return e
}

func (e *testEnv) write(fn func(ctx context.Context, tx *audit.Tx) error) {
	e.t.Helper()
	ctx := e.t.Context()
	if err := e.log.Write(ctx, e.store, func(tx *audit.Tx) error { return fn(ctx, tx) }); err != nil {
		e.t.Fatal(err)
	}
}

// invite creates an invited user and returns its sub and enrollment token.
func (e *testEnv) invite(name string) (string, string) {
	e.t.Helper()
	var sub string
	e.write(func(ctx context.Context, tx *audit.Tx) error {
		u, err := rbac.CreateUser(ctx, tx, cli, name)
		sub = u.Sub
		return err
	})
	return sub, e.issue(sub)
}

// issue issues a link for sub (enroll or re-enroll, by status).
func (e *testEnv) issue(sub string) string {
	e.t.Helper()
	var l authn.IssuedLink
	e.write(func(ctx context.Context, tx *audit.Tx) error {
		var err error
		l, err = authn.IssueLink(ctx, tx, cli, e.clock, sub)
		return err
	})
	e.tokens = append(e.tokens, l.Token)
	return l.Token
}

func (e *testEnv) count(query string, args ...any) int {
	e.t.Helper()
	var n int
	err := e.store.Read(e.t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(e.t.Context(), query, args...).Scan(&n)
	})
	if err != nil {
		e.t.Fatalf("%s: %v", query, err)
	}
	return n
}

// browser is one browser's cookie jar.
type browser struct {
	e       *testEnv
	cookies map[string]*http.Cookie
}

func (e *testEnv) browser() *browser { return &browser{e: e, cookies: map[string]*http.Cookie{}} }

func (b *browser) post(h http.HandlerFunc, path string, body any) *httptest.ResponseRecorder {
	b.e.t.Helper()
	return b.send(h, http.MethodPost, path, body)
}

// send calls h with a request from this browser. A nil body sends none;
// pathValues are name, value pairs for r.PathValue (the mux sets them in
// production).
func (b *browser) send(h http.HandlerFunc, method, path string, body any, pathValues ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	var r *http.Request
	if body == nil {
		r = httptest.NewRequest(method, testIssuer+path, nil)
	} else {
		raw, err := json.Marshal(body)
		if err != nil {
			b.e.t.Fatal(err)
		}
		r = httptest.NewRequest(method, testIssuer+path, bytes.NewReader(raw))
		r.Header.Set("Content-Type", "application/json")
	}
	for i := 0; i+1 < len(pathValues); i += 2 {
		r.SetPathValue(pathValues[i], pathValues[i+1])
	}
	for _, c := range b.cookies {
		r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	}
	w := httptest.NewRecorder()
	h(w, r)
	for _, c := range w.Result().Cookies() {
		if c.MaxAge < 0 {
			delete(b.cookies, c.Name)
		} else {
			b.cookies[c.Name] = c
		}
		if c.Name == session.CookieName && c.Value != "" {
			b.e.tokens = append(b.e.tokens, c.Value)
		}
	}
	return w
}

type beginResponse struct {
	Username string                      `json:"username"`
	Kind     string                      `json:"kind"`
	Options  protocol.CredentialCreation `json:"options"`
}

func (b *browser) begin(token string) (*httptest.ResponseRecorder, *beginResponse) {
	b.e.t.Helper()
	w := b.post(b.e.api.EnrollBegin, "/api/enroll/begin", map[string]string{"token": token})
	if w.Code != http.StatusOK {
		return w, nil
	}
	var resp beginResponse
	if err := json.Unmarshal(w.Body.Bytes(), &resp); err != nil {
		b.e.t.Fatal(err)
	}
	return w, &resp
}

// testPasskeyName is the name the tests' pages send for a new passkey: the
// Polish default, so a name outside ASCII is the norm (LANG §5.9).
const testPasskeyName = "Klucz dostępu"

// badPasskeyNames fail the rename rules; nil leaves the field out.
func badPasskeyNames() map[string]any {
	return map[string]any{
		"missing":             nil,
		"empty":               "",
		"blank":               "   ",
		"65 characters":       strings.Repeat("ą", authn.MaxPasskeyNameLen+1),
		"control character":   "Klucz\x07",
		"invisible character": "Klucz\u200b",
	}
}

func (b *browser) finish(token string, credential []byte) *httptest.ResponseRecorder {
	b.e.t.Helper()
	return b.finishNamed(token, credential, testPasskeyName)
}

// finishNamed sends name as the new passkey's name, or no name if nil.
func (b *browser) finishNamed(token string, credential []byte, name any) *httptest.ResponseRecorder {
	b.e.t.Helper()
	body := map[string]any{"token": token, "credential": json.RawMessage(credential)}
	if name != nil {
		body["name"] = name
	}
	return b.post(b.e.api.EnrollFinish, "/api/enroll/finish", body)
}

// enroll runs begin and finish with k and requires success.
func (b *browser) enroll(token string, k *authntest.SoftKey) {
	b.e.t.Helper()
	w, resp := b.begin(token)
	if resp == nil {
		b.e.t.Fatalf("begin: %d %s", w.Code, w.Body)
	}
	if w := b.finish(token, k.Create(b.e.t, &resp.Options, testIssuer)); w.Code != http.StatusNoContent {
		b.e.t.Fatalf("finish: %d %s", w.Code, w.Body)
	}
}

// signedIn reports whether the browser's session cookie is a live session
// of sub.
func (b *browser) signedIn(sub string) bool {
	b.e.t.Helper()
	c, ok := b.cookies[session.CookieName]
	if !ok {
		return false
	}
	r := httptest.NewRequest(http.MethodGet, testIssuer+"/", nil)
	r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
	s, err := session.Get(b.e.t.Context(), b.e.store, b.e.clock, r)
	return err == nil && s.UserSub == sub
}

func errorMessage(t *testing.T, w *httptest.ResponseRecorder) string {
	t.Helper()
	var body errorBody
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
		t.Fatalf("error body %q: %v", w.Body, err)
	}
	return body.Error
}

func TestEnroll(t *testing.T) {
	e := newTestEnv(t)
	alice, token := e.invite("alice")
	b := e.browser()

	w, resp := b.begin(token)
	if resp == nil {
		t.Fatalf("begin: %d %s", w.Code, w.Body)
	}
	pk := resp.Options.Response
	if resp.Username != "alice" || resp.Kind != authn.LinkEnroll {
		t.Errorf("begin = %q %q", resp.Username, resp.Kind)
	}
	if pk.RelyingParty.ID != "iam.example.com" || pk.User.Name != "alice" || len(pk.CredentialExcludeList) != 0 {
		t.Errorf("options: rp %q user %q exclusions %d", pk.RelyingParty.ID, pk.User.Name, len(pk.CredentialExcludeList))
	}
	if _, ok := b.cookies[authn.CeremonyCookieName]; !ok {
		t.Fatal("no ceremony cookie")
	}

	k := authntest.New(t, []byte(alice))
	w = b.finish(token, k.Create(t, &resp.Options, testIssuer))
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
		t.Error("not signed in after enrollment")
	}
	if n := e.count(`SELECT count(*) FROM users WHERE sub = ? AND status = 'active'`, alice); n != 1 {
		t.Error("alice not active")
	}
	if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ? AND credential_id = ?`, alice, k.ID); n != 1 {
		t.Error("passkey not stored")
	}
	if n := e.count(`SELECT count(*) FROM invites`); n != 0 {
		t.Error("link not consumed")
	}
	if n := e.count(`SELECT count(*) FROM audit_log WHERE actor = ? AND action = 'user.enrolled' AND client_ip = '192.0.2.1:1234'`, alice); n != 1 {
		t.Error("enrollment not audited with the user as actor and the client address")
	}

	// The link is single-use: begin and finish both refuse it now.
	if w, _ := b.begin(token); w.Code != http.StatusNotFound || errorMessage(t, w) != codeInvalidLink {
		t.Errorf("begin after use: %d %s", w.Code, w.Body)
	}
	if w := b.finish(token, authntest.New(t, []byte(alice)).Create(t, &resp.Options, testIssuer)); w.Code != http.StatusNotFound {
		t.Errorf("finish after use: %d %s", w.Code, w.Body)
	}
}

// The same finish request sent again after it was stored (a lost response
// the browser or a proxy resends) gets 409, not the used-up link's 404 or
// the used-up ceremony's 400: the page tells the device to drop a passkey
// refused with those (PRD §5.2, M4.R5), which would lock the user out.
// TestEnrollFinishPasskeyName: the page names the new passkey (LANG §5.9).
// A missing or bad name is refused before the link or the ceremony is
// touched, so nothing changes and the very same passkey then enrolls with
// a good name (LANG §6).
func TestEnrollFinishPasskeyName(t *testing.T) {
	e := newTestEnv(t)
	alice, token := e.invite("alice")
	b := e.browser()
	w, resp := b.begin(token)
	if resp == nil {
		t.Fatalf("begin: %d %s", w.Code, w.Body)
	}
	credential := authntest.New(t, []byte(alice)).Create(t, &resp.Options, testIssuer)
	before := e.count(`SELECT count(*) FROM audit_log`)
	for what, name := range badPasskeyNames() {
		t.Run(what, func(t *testing.T) {
			wantStatus(t, b.finishNamed(token, credential, name), http.StatusBadRequest, codeInvalidPasskeyName)
			if n := e.count(`SELECT count(*) FROM passkeys`); n != 0 {
				t.Errorf("%d passkeys stored", n)
			}
			if n := e.count(`SELECT count(*) FROM invites`); n != 1 {
				t.Error("link consumed")
			}
			if n := e.count(`SELECT count(*) FROM audit_log`); n != before {
				t.Errorf("audit grew from %d to %d", before, n)
			}
			if _, ok := b.cookies[authn.CeremonyCookieName]; !ok || b.signedIn(alice) {
				t.Error("the ceremony was used up or the user signed in")
			}
		})
	}
	if w := b.finish(token, credential); w.Code != http.StatusNoContent {
		t.Fatalf("finish with a good name: %d %s", w.Code, w.Body)
	}
	if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ? AND name = ?`, alice, testPasskeyName); n != 1 {
		t.Errorf("passkey not stored as %q", testPasskeyName)
	}
}

func TestEnrollFinishResent(t *testing.T) {
	for _, kind := range []string{authn.LinkEnroll, authn.LinkReenroll} {
		t.Run(kind, func(t *testing.T) {
			e := newTestEnv(t)
			sub, token := e.invite("alice")
			if kind == authn.LinkReenroll {
				e.browser().enroll(token, authntest.New(t, []byte(sub)))
				token = e.issue(sub)
			}
			b := e.browser()
			_, resp := b.begin(token)
			if resp == nil {
				t.Fatal("begin failed")
			}
			ceremony := b.cookies[authn.CeremonyCookieName]
			cred := authntest.New(t, []byte(sub)).Create(t, &resp.Options, testIssuer)
			if w := b.finish(token, cred); w.Code != http.StatusNoContent {
				t.Fatalf("finish: %d %s", w.Code, w.Body)
			}
			before := e.count(`SELECT count(*) FROM audit_log`)

			// Resent with the ceremony cookie the first one carried.
			b.cookies[authn.CeremonyCookieName] = ceremony
			wantStatus(t, b.finish(token, cred), http.StatusConflict, codePasskeyExists)
			// Or without it (another resend): still 409.
			delete(b.cookies, authn.CeremonyCookieName)
			wantStatus(t, b.finish(token, cred), http.StatusConflict, codePasskeyExists)

			if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, sub); n != 1 {
				t.Errorf("alice has %d passkeys, want 1", n)
			}
			if !b.signedIn(sub) {
				t.Error("the resend ended the session")
			}
			if n := e.count(`SELECT count(*) FROM audit_log`); n != before {
				t.Errorf("resends wrote %d audit entries", n-before)
			}
		})
	}
}

// Negative: with a live link but no ceremony, an unstored passkey (or a
// response whose rawId can't be read) still gets 400, and with an unusable
// link, 404.
func TestEnrollFinishRefusedUnstored(t *testing.T) {
	e := newTestEnv(t)
	sub, token := e.invite("alice")
	b := e.browser()
	_, resp := b.begin(token)
	if resp == nil {
		t.Fatal("begin failed")
	}
	cred := authntest.New(t, []byte(sub)).Create(t, &resp.Options, testIssuer)
	delete(b.cookies, authn.CeremonyCookieName)
	wantStatus(t, b.finish(token, cred), http.StatusBadRequest, codeStartAgain)
	for _, bad := range []string{`{"rawId":"!!"}`, `{"rawId":""}`, `[]`} {
		wantStatus(t, b.finish(token, []byte(bad)), http.StatusBadRequest, codeStartAgain)
		wantStatus(t, b.finish(strings.Repeat("A", 43), []byte(bad)), http.StatusNotFound, codeInvalidLink)
	}
	wantStatus(t, b.finish(strings.Repeat("A", 43), cred), http.StatusNotFound, codeInvalidLink)
}

// Re-enrollment replaces the user's passkeys and ends all their sessions,
// including the one in this browser, then signs in afresh (PRD §5.2).
func TestReenroll(t *testing.T) {
	e := newTestEnv(t)
	bob, token := e.invite("bob")
	b1, b2 := e.browser(), e.browser()
	old := authntest.New(t, []byte(bob))
	b1.enroll(token, old)
	// Re-enrolling in b2 ends b1's session and removes the old passkey.
	b2.enroll(e.issue(bob), authntest.New(t, []byte(bob)))
	if b1.signedIn(bob) {
		t.Fatal("re-enroll in another browser left b1 signed in")
	}
	b1.enroll(e.issue(bob), old)
	if !b1.signedIn(bob) || b2.signedIn(bob) {
		t.Errorf("after re-enroll: b1 %v, b2 %v; want true, false", b1.signedIn(bob), b2.signedIn(bob))
	}
	if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, bob); n != 1 {
		t.Errorf("bob has %d passkeys, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM sessions WHERE user_sub = ?`, bob); n != 1 {
		t.Errorf("bob has %d sessions, want 1", n)
	}
	// With a re-enroll link the begin response says so.
	if _, resp := e.browser().begin(e.issue(bob)); resp == nil || resp.Kind != authn.LinkReenroll {
		t.Errorf("begin with a re-enroll link: %+v", resp)
	}
}

// A session the browser presents is ended at enrollment: every sign-in
// gets a new ID (PRD §5.3), even when the old session was another user's.
func TestEnrollEndsPresentedSession(t *testing.T) {
	e := newTestEnv(t)
	admin, adminToken := e.invite("admin")
	carol, carolToken := e.invite("carol")
	b := e.browser()
	b.enroll(adminToken, authntest.New(t, []byte(admin)))
	if !b.signedIn(admin) {
		t.Fatal("admin not signed in")
	}
	b.enroll(carolToken, authntest.New(t, []byte(carol)))
	if !b.signedIn(carol) {
		t.Error("carol not signed in")
	}
	if n := e.count(`SELECT count(*) FROM sessions WHERE user_sub = ?`, admin); n != 0 {
		t.Errorf("admin's presented session not ended")
	}
	// Audited as replaced by carol's sign-in, not as the admin logging out.
	if n := e.count(`SELECT count(*) FROM audit_log WHERE action = 'session.ended' AND target = ?
		AND actor = ? AND details = 'reason=signin count=1'`, admin, carol); n != 1 {
		t.Errorf("ended session not audited as reason=signin by carol")
	}
}

// Every failed finish leaves the link usable.
func TestEnrollFinishRefused(t *testing.T) {
	cases := []struct {
		name   string
		run    func(e *testEnv, b *browser, sub, token string) *httptest.ResponseRecorder
		status int
		msg    string
	}{
		{"no ceremony", func(e *testEnv, b *browser, sub, token string) *httptest.ResponseRecorder {
			other := e.browser()
			_, resp := other.begin(token)
			// b never began: its finish has no ceremony cookie.
			return b.finish(token, authntest.New(e.t, []byte(sub)).Create(e.t, &resp.Options, testIssuer))
		}, 400, codeStartAgain},
		{"ceremony from another browser", func(e *testEnv, b *browser, sub, token string) *httptest.ResponseRecorder {
			b.begin(token)
			other := e.browser()
			_, resp := other.begin(token)
			// b presents its own ceremony with a response to other's challenge.
			return b.finish(token, authntest.New(e.t, []byte(sub)).Create(e.t, &resp.Options, testIssuer))
		}, 400, codeRegistrationRejected},
		{"expired ceremony", func(e *testEnv, b *browser, sub, token string) *httptest.ResponseRecorder {
			_, resp := b.begin(token)
			e.clock = e.clock.Add(authn.CeremonyTTL)
			return b.finish(token, authntest.New(e.t, []byte(sub)).Create(e.t, &resp.Options, testIssuer))
		}, 400, codeStartAgain},
		{"ceremony reused", func(e *testEnv, b *browser, sub, token string) *httptest.ResponseRecorder {
			_, resp := b.begin(token)
			k := authntest.New(e.t, []byte(sub))
			k.Origin = "https://evil.example.com"
			cookie := b.cookies[authn.CeremonyCookieName]
			b.finish(token, k.Create(e.t, &resp.Options, testIssuer))
			b.cookies[authn.CeremonyCookieName] = cookie
			k.Origin = ""
			return b.finish(token, k.Create(e.t, &resp.Options, testIssuer))
		}, 400, codeStartAgain},
		{"wrong origin", func(e *testEnv, b *browser, sub, token string) *httptest.ResponseRecorder {
			_, resp := b.begin(token)
			k := authntest.New(e.t, []byte(sub))
			k.Origin = "https://evil.example.com"
			return b.finish(token, k.Create(e.t, &resp.Options, testIssuer))
		}, 400, codeRegistrationRejected},
		{"no user verification", func(e *testEnv, b *browser, sub, token string) *httptest.ResponseRecorder {
			_, resp := b.begin(token)
			k := authntest.New(e.t, []byte(sub))
			k.Flags = authntest.FlagUP
			return b.finish(token, k.Create(e.t, &resp.Options, testIssuer))
		}, 400, codeRegistrationRejected},
		{"garbage credential", func(e *testEnv, b *browser, sub, token string) *httptest.ResponseRecorder {
			b.begin(token)
			return b.finish(token, []byte(`{"id":"x"}`))
		}, 400, codeRegistrationRejected},
		{"unknown token", func(e *testEnv, b *browser, sub, token string) *httptest.ResponseRecorder {
			_, resp := b.begin(token)
			return b.finish(strings.Repeat("A", 43), authntest.New(e.t, []byte(sub)).Create(e.t, &resp.Options, testIssuer))
		}, 404, codeInvalidLink},
		{"link expired between begin and finish", func(e *testEnv, b *browser, sub, token string) *httptest.ResponseRecorder {
			e.clock = e.clock.Add(authn.EnrollLinkTTL - time.Minute)
			_, resp := b.begin(token)
			e.clock = e.clock.Add(time.Minute)
			w := b.finish(token, authntest.New(e.t, []byte(sub)).Create(e.t, &resp.Options, testIssuer))
			// Refused by the lookup, before the ceremony: it stays usable.
			if _, ok := b.cookies[authn.CeremonyCookieName]; !ok {
				e.t.Error("ceremony used up by a refused lookup")
			}
			return w
		}, 404, codeInvalidLink},
		{"link expires during finish", func(e *testEnv, b *browser, sub, token string) *httptest.ResponseRecorder {
			// The lookup sees the link 1 s before expiry; every later
			// clock read is a second later, so the consume in the
			// transaction finds it expired: the race between lookup and
			// consume, refused in the transaction after the ceremony.
			e.clock = e.clock.Add(authn.EnrollLinkTTL - 2*time.Minute)
			_, resp := b.begin(token)
			cred := authntest.New(e.t, []byte(sub)).Create(e.t, &resp.Options, testIssuer)
			e.clock = e.clock.Add(2*time.Minute - time.Second)
			e.step = time.Second
			w := b.finish(token, cred)
			e.step = 0
			if _, ok := b.cookies[authn.CeremonyCookieName]; ok {
				e.t.Error("finish refused before the ceremony ran")
			}
			if n := e.count(`SELECT count(*) FROM invites WHERE user_sub = ?`, sub); n != 1 {
				e.t.Error("expired link deleted although the transaction failed")
			}
			return w
		}, 404, codeInvalidLink},
		{"another user's link", func(e *testEnv, b *browser, sub, token string) *httptest.ResponseRecorder {
			// The ceremony is for sub; finishing it with dave's token
			// must not enroll anyone.
			_, resp := b.begin(token)
			dave, daveToken := e.invite("dave")
			w := b.finish(daveToken, authntest.New(e.t, []byte(sub)).Create(e.t, &resp.Options, testIssuer))
			if n := e.count(`SELECT count(*) FROM invites WHERE user_sub = ?`, dave); n != 1 {
				e.t.Error("dave's link consumed")
			}
			return w
		}, 400, codeRegistrationRejected},
		{"passkey already registered", func(e *testEnv, b *browser, sub, token string) *httptest.ResponseRecorder {
			eve, eveToken := e.invite("eve")
			k := authntest.New(e.t, []byte(eve))
			e.browser().enroll(eveToken, k)
			_, resp := b.begin(token)
			return b.finish(token, k.Create(e.t, &resp.Options, testIssuer))
		}, 409, codePasskeyExists},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newTestEnv(t)
			sub, token := e.invite("alice")
			b := e.browser()
			w := c.run(e, b, sub, token)
			if w.Code != c.status || errorMessage(t, w) != c.msg {
				t.Fatalf("got %d %s, want %d %q", w.Code, w.Body, c.status, c.msg)
			}
			if _, ok := b.cookies[session.CookieName]; ok {
				t.Error("session cookie set")
			}
			if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, sub); n != 0 {
				t.Error("passkey stored")
			}
			if n := e.count(`SELECT count(*) FROM audit_log WHERE action = 'user.enrolled' AND target = ?`, sub); n != 0 {
				t.Error("enrollment audited")
			}
			if c.status == 404 {
				return
			}
			// The link survived: a clean attempt still works.
			e.clock = time.Unix(1_800_000_000, 0)
			e.browser().enroll(token, authntest.New(t, []byte(sub)))
		})
	}
}

func TestEnrollBeginRefused(t *testing.T) {
	e := newTestEnv(t)
	sub, token := e.invite("alice")
	disabled, disabledToken := e.invite("mallory")
	e.write(func(ctx context.Context, tx *audit.Tx) error { return rbac.DisableUser(ctx, tx, cli, disabled) })
	revoked := token
	token = e.issue(sub)

	for _, c := range []struct{ name, token string }{
		{"revoked by re-issue", revoked},
		{"disabled user", disabledToken},
		{"empty", ""},
		{"unknown", strings.Repeat("A", 43)},
		{"malformed", "../../etc/passwd"},
	} {
		t.Run(c.name, func(t *testing.T) {
			b := e.browser()
			w, _ := b.begin(c.token)
			if w.Code != http.StatusNotFound || errorMessage(t, w) != codeInvalidLink {
				t.Errorf("got %d %s", w.Code, w.Body)
			}
			if len(b.cookies) != 0 {
				t.Error("cookie set for an invalid link")
			}
		})
	}
	t.Run("expired", func(t *testing.T) {
		e.clock = e.clock.Add(authn.EnrollLinkTTL)
		defer func() { e.clock = e.clock.Add(-authn.EnrollLinkTTL) }()
		if w, _ := e.browser().begin(token); w.Code != http.StatusNotFound {
			t.Errorf("got %d", w.Code)
		}
	})
	t.Run("current link still works", func(t *testing.T) {
		if w, _ := e.browser().begin(token); w.Code != http.StatusOK {
			t.Errorf("got %d %s", w.Code, w.Body)
		}
	})
}

func TestEnrollBadRequests(t *testing.T) {
	e := newTestEnv(t)
	_, token := e.invite("alice")
	for _, c := range []struct {
		name        string
		h           http.HandlerFunc
		contentType string
		body        string
		status      int
	}{
		{"begin unknown field", e.api.EnrollBegin, "application/json", `{"token":"` + token + `","sub":"x"}`, 400},
		{"begin form body", e.api.EnrollBegin, "application/x-www-form-urlencoded", "token=" + token, 415},
		{"finish unknown field", e.api.EnrollFinish, "application/json", `{"token":"` + token + `","credential":{},"x":1}`, 400},
		{"finish token not a string", e.api.EnrollFinish, "application/json", `{"token":1,"credential":{}}`, 400},
	} {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest(http.MethodPost, testIssuer+"/api/enroll/x", strings.NewReader(c.body))
			r.Header.Set("Content-Type", c.contentType)
			w := httptest.NewRecorder()
			c.h(w, r)
			if w.Code != c.status {
				t.Errorf("got %d %s, want %d", w.Code, w.Body, c.status)
			}
		})
	}
	if n := e.count(`SELECT count(*) FROM invites`); n != 1 {
		t.Error("link consumed by a bad request")
	}
}

// dump returns every row of the tables re-enrollment touches, plus the
// audit chain head, as text: equal dumps mean nothing changed.
func (e *testEnv) dump() string {
	e.t.Helper()
	return e.dumpRows(
		`SELECT sub || '|' || username || '|' || status FROM users ORDER BY sub`,
		`SELECT id || '|' || hex(credential_id) || '|' || user_sub || '|' || hex(public_key) || '|' ||
				sign_count || '|' || backup_eligible || '|' || name || '|' || created_at FROM passkeys ORDER BY id`,
		`SELECT hex(id_hash) || '|' || user_sub || '|' || auth_time || '|' || last_active || '|' || created_at
				FROM sessions ORDER BY id_hash`,
		`SELECT user_sub || '|' || hex(token_hash) || '|' || kind || '|' || expires_at FROM invites ORDER BY user_sub`,
		auditHead,
	)
}

// auditHead is the audit chain's length, last seq and last hash.
const auditHead = `SELECT count(*) || '|' || coalesce(max(seq), 0) || '|' || coalesce((SELECT hex(hash) FROM audit_log
	ORDER BY seq DESC LIMIT 1), '') FROM audit_log`

// dumpRows returns the text rows of each query, separated by "--".
func (e *testEnv) dumpRows(queries ...string) string {
	e.t.Helper()
	var b strings.Builder
	err := e.store.Read(e.t.Context(), func(tx *sql.Tx) error {
		for _, q := range queries {
			rows, err := tx.QueryContext(e.t.Context(), q)
			if err != nil {
				return err
			}
			for rows.Next() {
				var s string
				if err := rows.Scan(&s); err != nil {
					rows.Close()
					return err
				}
				b.WriteString(s + "\n")
			}
			if err := rows.Err(); err != nil {
				rows.Close()
				return err
			}
			if err := rows.Close(); err != nil {
				return err
			}
			b.WriteString("--\n")
		}
		return nil
	})
	if err != nil {
		e.t.Fatal(err)
	}
	return b.String()
}

// reenrollFixture: bob and carol are active, each with 2 passkeys, 2
// signed-in browsers and a current re-enroll link.
type reenrollFixture struct {
	bob, carol                 string
	bobKey, carolKey           *authntest.SoftKey
	bobLink, carolLink         string
	bobBrowsers, carolBrowsers []*browser
}

func (e *testEnv) reenrollFixture() *reenrollFixture {
	e.t.Helper()
	f := &reenrollFixture{}
	for _, u := range []struct {
		name     string
		sub      *string
		key      **authntest.SoftKey
		link     *string
		browsers *[]*browser
	}{
		{"bob", &f.bob, &f.bobKey, &f.bobLink, &f.bobBrowsers},
		{"carol", &f.carol, &f.carolKey, &f.carolLink, &f.carolBrowsers},
	} {
		sub, k, b1 := e.enrolled(u.name)
		// A second passkey; its key bytes are never used.
		e.write(func(ctx context.Context, tx *audit.Tx) error {
			_, err := tx.ExecContext(ctx, `INSERT INTO passkeys (credential_id, user_sub, public_key,
				sign_count, backup_eligible, name, created_at) VALUES (?, ?, x'00', 0, 0, 'second', 0)`,
				[]byte("second-"+u.name), sub)
			return err
		})
		b2 := e.browser()
		if w := b2.login(k); w.Code != http.StatusNoContent {
			e.t.Fatalf("login: %d %s", w.Code, w.Body)
		}
		*u.sub, *u.key, *u.link, *u.browsers = sub, k, e.issue(sub), []*browser{b1, b2}
	}
	return f
}

// A refused re-enrollment of an active user with 2 passkeys and 2 sessions
// changes nothing (PRD §5.2): both sessions stay signed in, the passkeys
// and the link stay usable, and no audit entry is stored or logged. The
// re-enrolling browser is one of bob's signed-in ones and stays signed in.
func TestReenrollFinishRefused(t *testing.T) {
	cases := []struct {
		name   string
		run    func(e *testEnv, f *reenrollFixture, b *browser) *httptest.ResponseRecorder
		status int
		msg    string
	}{
		{"passkey registered to another user", func(e *testEnv, f *reenrollFixture, b *browser) *httptest.ResponseRecorder {
			// Refused in the transaction, after bob's passkeys and
			// sessions were deleted.
			_, resp := b.begin(f.bobLink)
			return b.finish(f.bobLink, f.carolKey.Create(e.t, &resp.Options, testIssuer))
		}, 409, codePasskeyExists},
		{"link expired mid-ceremony", func(e *testEnv, f *reenrollFixture, b *browser) *httptest.ResponseRecorder {
			// The lookup before the ceremony sees the link 1 s before
			// expiry; every later clock read is a second later, so the
			// consume in the transaction finds it expired.
			e.clock = e.clock.Add(authn.ReenrollLinkTTL - 2*time.Minute)
			_, resp := b.begin(f.bobLink)
			cred := authntest.New(e.t, []byte(f.bob)).Create(e.t, &resp.Options, testIssuer)
			e.clock = e.clock.Add(2*time.Minute - time.Second)
			e.step = time.Second
			w := b.finish(f.bobLink, cred)
			e.step = 0
			if _, ok := b.cookies[authn.CeremonyCookieName]; ok {
				e.t.Error("finish refused before the ceremony ran")
			}
			return w
		}, 404, codeInvalidLink},
		{"another user's link", func(e *testEnv, f *reenrollFixture, b *browser) *httptest.ResponseRecorder {
			// Bob's ceremony finished with carol's re-enroll link.
			_, resp := b.begin(f.bobLink)
			return b.finish(f.carolLink, authntest.New(e.t, []byte(f.bob)).Create(e.t, &resp.Options, testIssuer))
		}, 400, codeRegistrationRejected},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newTestEnv(t)
			f := e.reenrollFixture()
			start := e.clock
			before, logsBefore := e.dump(), e.logs.Len()

			w := c.run(e, f, f.bobBrowsers[0])
			if w.Code != c.status || errorMessage(t, w) != c.msg {
				t.Fatalf("got %d %s, want %d %q", w.Code, w.Body, c.status, c.msg)
			}
			if after := e.dump(); after != before {
				t.Errorf("refused re-enrollment changed the database:\nbefore:\n%s\nafter:\n%s", before, after)
			}
			if logs := e.logs.String()[logsBefore:]; strings.Contains(logs, `"msg":"audit"`) {
				t.Errorf("a rolled-back audit entry reached the log: %s", logs)
			}

			e.clock = start
			for i, b := range f.bobBrowsers {
				if !b.signedIn(f.bob) {
					t.Errorf("bob's browser %d signed out", i)
				}
			}
			for i, b := range f.carolBrowsers {
				if !b.signedIn(f.carol) {
					t.Errorf("carol's browser %d signed out", i)
				}
			}
			// The old passkey still signs bob in, and his link still
			// re-enrolls him.
			if w := e.browser().login(f.bobKey); w.Code != http.StatusNoContent {
				t.Errorf("login with bob's old passkey: %d %s", w.Code, w.Body)
			}
			nb := e.browser()
			nb.enroll(f.bobLink, authntest.New(t, []byte(f.bob)))
			if !nb.signedIn(f.bob) || f.bobBrowsers[0].signedIn(f.bob) {
				t.Error("re-enroll after the refusal did not replace bob's sessions")
			}
			if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, f.carol); n != 2 {
				t.Errorf("carol has %d passkeys, want 2", n)
			}
			for _, b := range f.carolBrowsers {
				if !b.signedIn(f.carol) {
					t.Error("carol signed out by bob's re-enroll")
				}
			}
		})
	}
}
