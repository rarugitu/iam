package api

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/authn"
	"github.com/rarugitu/iam/internal/authn/authntest"
	"github.com/rarugitu/iam/internal/rbac"
)

// self sends a request through the SignedIn guard to h.
func (b *browser) self(h SelfHandler, method, path string, body any, pathValues ...string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	return b.send(b.e.api.SignedIn(h), method, path, body, pathValues...)
}

func (b *browser) myPasskeys() myPasskeysResponse {
	b.e.t.Helper()
	w := b.self(b.e.api.MyPasskeys, "GET", "/api/passkeys", nil)
	if w.Code != http.StatusOK {
		b.e.t.Fatalf("GET /api/passkeys: %d %s", w.Code, w.Body)
	}
	return decode[myPasskeysResponse](b.e.t, w)
}

// addBegin starts adding a passkey and returns the creation options.
func (b *browser) addBegin() *protocol.CredentialCreation {
	b.e.t.Helper()
	w := b.self(b.e.api.AddPasskeyBegin, "POST", "/api/passkeys/begin", map[string]any{})
	if w.Code != http.StatusOK {
		b.e.t.Fatalf("add begin: %d %s", w.Code, w.Body)
	}
	resp := decode[struct {
		Options protocol.CredentialCreation `json:"options"`
	}](b.e.t, w)
	return &resp.Options
}

func (b *browser) addFinish(credential []byte) *httptest.ResponseRecorder {
	b.e.t.Helper()
	return b.addFinishNamed(credential, testPasskeyName)
}

// addFinishNamed sends name as the new passkey's name, or no name if nil.
func (b *browser) addFinishNamed(credential []byte, name any) *httptest.ResponseRecorder {
	b.e.t.Helper()
	body := map[string]any{"credential": json.RawMessage(credential)}
	if name != nil {
		body["name"] = name
	}
	return b.self(b.e.api.AddPasskeyFinish, "POST", "/api/passkeys/finish", body)
}

// addPasskey adds k as a passkey of the signed-in user and returns its
// row ID.
func (b *browser) addPasskey(k *authntest.SoftKey) int64 {
	b.e.t.Helper()
	w := b.addFinish(k.Create(b.e.t, b.addBegin(), testIssuer))
	if w.Code != http.StatusCreated {
		b.e.t.Fatalf("add finish: %d %s", w.Code, w.Body)
	}
	return decode[struct {
		Passkey passkeyJSON `json:"passkey"`
	}](b.e.t, w).Passkey.ID
}

func (b *browser) rename(id int64, name string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	p := strconv.FormatInt(id, 10)
	return b.self(b.e.api.RenamePasskey, "PUT", "/api/passkeys/"+p, map[string]string{"name": name}, "id", p)
}

func (b *browser) removeMine(id string) *httptest.ResponseRecorder {
	b.e.t.Helper()
	return b.self(b.e.api.RemoveMyPasskey, "DELETE", "/api/passkeys/"+id, nil, "id", id)
}

func TestMyPasskeysList(t *testing.T) {
	e := newTestEnv(t)
	_, k, b := e.enrolled("alice")
	e.enrolled("bob")
	got := b.myPasskeys()
	if got.Username != "alice" || len(got.Passkeys) != 1 || got.Passkeys[0].Name != testPasskeyName ||
		got.Passkeys[0].ID != e.passkeyID(k.ID) || got.Passkeys[0].CreatedAt != e.clock.Unix() {
		t.Errorf("GET /api/passkeys = %+v", got)
	}
	// Row IDs only: the credential ID never reaches the page.
	w := b.self(e.api.MyPasskeys, "GET", "/api/passkeys", nil)
	if bytes.Contains(w.Body.Bytes(), []byte(base64.RawURLEncoding.EncodeToString(k.ID))) {
		t.Error("the response contains the credential ID")
	}
}

// TestAddPasskeyFinishName: a missing or bad name is refused before the
// ceremony is used up and stores nothing (LANG §5.9, §6); the very same
// passkey then adds with a good name.
func TestAddPasskeyFinishName(t *testing.T) {
	e := newTestEnv(t)
	sub, _, b := e.enrolled("alice")
	credential := authntest.New(t, []byte(sub)).Create(t, b.addBegin(), testIssuer)
	before := e.count(`SELECT count(*) FROM audit_log`)
	for what, name := range badPasskeyNames() {
		t.Run(what, func(t *testing.T) {
			wantStatus(t, b.addFinishNamed(credential, name), http.StatusBadRequest, codeInvalidPasskeyName)
			if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, sub); n != 1 {
				t.Errorf("%d passkeys, want 1", n)
			}
			if n := e.count(`SELECT count(*) FROM audit_log`); n != before {
				t.Errorf("audit grew from %d to %d", before, n)
			}
		})
	}
	w := b.addFinishNamed(credential, "Passkey")
	if w.Code != http.StatusCreated {
		t.Fatalf("finish with a good name: %d %s", w.Code, w.Body)
	}
	if added := decode[struct {
		Passkey passkeyJSON `json:"passkey"`
	}](t, w).Passkey; added.Name != "Passkey" {
		t.Errorf("added %+v", added)
	}
}

// PRD §5.2: a signed-in user adds a passkey; the existing ones go out as
// excludeCredentials, and the new one signs in.
func TestAddPasskey(t *testing.T) {
	e := newTestEnv(t)
	sub, k1, b := e.enrolled("alice")
	opts := b.addBegin()
	if ex := opts.Response.CredentialExcludeList; len(ex) != 1 || !bytes.Equal(ex[0].CredentialID, k1.ID) {
		t.Errorf("excludeCredentials = %+v, want alice's passkey", ex)
	}
	k2 := authntest.New(t, []byte(sub))
	w := b.addFinish(k2.Create(t, opts, testIssuer))
	if w.Code != http.StatusCreated {
		t.Fatalf("finish: %d %s", w.Code, w.Body)
	}
	added := decode[struct {
		Passkey passkeyJSON `json:"passkey"`
	}](t, w).Passkey
	if added.ID != e.passkeyID(k2.ID) || added.Name != testPasskeyName {
		t.Errorf("added %+v", added)
	}
	if got := b.myPasskeys().Passkeys; len(got) != 2 || got[1].ID != added.ID {
		t.Errorf("passkeys = %+v", got)
	}
	if n := e.audited(sub, "passkey.added", sub, fmt.Sprintf("passkey=%d", added.ID)); n != 1 {
		t.Errorf("%d passkey.added entries, want 1", n)
	}
	// Both passkeys sign in, in a new browser.
	for _, k := range []*authntest.SoftKey{k1, k2} {
		other := e.browser()
		if w := other.login(k); w.Code != http.StatusNoContent || !other.signedIn(sub) {
			t.Errorf("login: %d %s", w.Code, w.Body)
		}
	}
	// Adding doesn't sign the browser out.
	if !b.signedIn(sub) {
		t.Error("adding a passkey ended the session")
	}
}

func TestAddPasskeyRefused(t *testing.T) {
	e := newTestEnv(t)
	sub, k1, b := e.enrolled("alice")
	bobSub, _, bob := e.enrolled("bob")
	_, carolToken := e.invite("carol")
	before := e.count(`SELECT count(*) FROM audit_log`)

	t.Run("no ceremony", func(t *testing.T) {
		k := authntest.New(t, []byte(sub))
		opts := b.addBegin()
		cred := k.Create(t, opts, testIssuer)
		delete(b.cookies, authn.CeremonyCookieName)
		w := b.addFinish(cred)
		wantStatus(t, w, http.StatusBadRequest, codeStartAgain)
	})
	t.Run("ceremony used twice", func(t *testing.T) {
		k := authntest.New(t, []byte(sub))
		opts := b.addBegin()
		cookie := b.cookies[authn.CeremonyCookieName]
		// A refused first try uses the ceremony up.
		w := b.addFinish(k.Create(t, opts, "https://evil.example"))
		wantStatus(t, w, http.StatusBadRequest, codeRegistrationRejected)
		b.cookies[authn.CeremonyCookieName] = cookie
		wantStatus(t, b.addFinish(k.Create(t, opts, testIssuer)), http.StatusBadRequest, codeStartAgain)
	})
	t.Run("already registered", func(t *testing.T) {
		// The software authenticator ignores excludeCredentials; iam
		// still refuses a credential ID it has.
		wantStatus(t, b.addFinish(k1.Create(t, b.addBegin(), testIssuer)), http.StatusConflict, codePasskeyExists)
	})
	t.Run("ceremony of another user", func(t *testing.T) {
		// Alice's ceremony cookie ends up in bob's browser: the ceremony's
		// user handle isn't bob's, so the library refuses it.
		opts := b.addBegin()
		bob.cookies[authn.CeremonyCookieName] = b.cookies[authn.CeremonyCookieName]
		w := bob.addFinish(authntest.New(t, []byte(sub)).Create(t, opts, testIssuer))
		wantStatus(t, w, http.StatusBadRequest, codeRegistrationRejected)
	})
	t.Run("enrollment ceremony of another user", func(t *testing.T) {
		// Bob's browser starts an enrollment ceremony for carol's link and
		// finishes it at My passkeys: the ceremony is carol's, so bob
		// can't add her new passkey to his account, and her link stays
		// usable.
		_, resp := bob.begin(carolToken)
		if resp == nil {
			t.Fatal("enroll begin failed")
		}
		w := bob.addFinish(authntest.New(t, []byte(bobSub)).Create(t, &resp.Options, testIssuer))
		wantStatus(t, w, http.StatusBadRequest, codeRegistrationRejected)
		if _, resp := bob.begin(carolToken); resp == nil {
			t.Error("carol's link is no longer usable")
		}
	})
	t.Run("wrong origin", func(t *testing.T) {
		w := b.addFinish(authntest.New(t, []byte(sub)).Create(t, b.addBegin(), "https://evil.example"))
		wantStatus(t, w, http.StatusBadRequest, codeRegistrationRejected)
	})
	t.Run("no user verification", func(t *testing.T) {
		k := authntest.New(t, []byte(sub))
		k.Flags = authntest.FlagUP
		wantStatus(t, b.addFinish(k.Create(t, b.addBegin(), testIssuer)), http.StatusBadRequest, codeRegistrationRejected)
	})
	t.Run("unknown field", func(t *testing.T) {
		w := b.self(e.api.AddPasskeyFinish, "POST", "/api/passkeys/finish", map[string]any{"credential": json.RawMessage(`{}`), "sub": bobSub})
		if w.Code != http.StatusBadRequest {
			t.Errorf("status %d, want 400", w.Code)
		}
	})
	if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, sub); n != 1 {
		t.Errorf("alice has %d passkeys, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, bobSub); n != 1 {
		t.Errorf("bob has %d passkeys, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_log`); n != before {
		t.Errorf("refused adds wrote %d audit entries", n-before)
	}
}

// The same add request sent again after it was stored (a lost response
// the browser or a proxy resends) finds its ceremony used up, but gets 409,
// not 400: the page tells the device to drop a passkey refused with 400
// (PRD §5.2, M4.R5). The negative, an unstored passkey with no ceremony,
// is TestAddPasskeyRefused's "no ceremony".
func TestAddPasskeyResent(t *testing.T) {
	e := newTestEnv(t)
	sub, _, b := e.enrolled("alice")
	opts := b.addBegin()
	ceremony := b.cookies[authn.CeremonyCookieName]
	cred := authntest.New(t, []byte(sub)).Create(t, opts, testIssuer)
	if w := b.addFinish(cred); w.Code != http.StatusCreated {
		t.Fatalf("add finish: %d %s", w.Code, w.Body)
	}
	before := e.count(`SELECT count(*) FROM audit_log`)
	b.cookies[authn.CeremonyCookieName] = ceremony
	wantStatus(t, b.addFinish(cred), http.StatusConflict, codePasskeyExists)
	delete(b.cookies, authn.CeremonyCookieName)
	wantStatus(t, b.addFinish(cred), http.StatusConflict, codePasskeyExists)
	if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, sub); n != 2 {
		t.Errorf("alice has %d passkeys, want 2", n)
	}
	if n := e.count(`SELECT count(*) FROM audit_log`); n != before {
		t.Errorf("resends wrote %d audit entries", n-before)
	}
}

// PRD §5.1: at most 10 passkeys. begin refuses the 11th; so does finish
// when one was added meanwhile.
func TestAddPasskeyMax(t *testing.T) {
	e := newTestEnv(t)
	sub, _, b := e.enrolled("alice")
	for len(b.myPasskeys().Passkeys) < authn.MaxPasskeys-1 {
		b.addPasskey(authntest.New(t, []byte(sub)))
	}
	opts := b.addBegin() // the 10th may start
	// Meanwhile another tab adds the 10th.
	other := &browser{e: e, cookies: map[string]*http.Cookie{}}
	for name, c := range b.cookies {
		if name != authn.CeremonyCookieName {
			other.cookies[name] = c
		}
	}
	other.addPasskey(authntest.New(t, []byte(sub)))
	w := b.addFinish(authntest.New(t, []byte(sub)).Create(t, opts, testIssuer))
	wantStatus(t, w, http.StatusConflict, codeTooManyPasskeys)
	w = b.self(e.api.AddPasskeyBegin, "POST", "/api/passkeys/begin", map[string]any{})
	wantStatus(t, w, http.StatusConflict, codeTooManyPasskeys)
	if _, ok := w.Result().Header["Set-Cookie"]; ok {
		t.Error("a refused begin set a ceremony cookie")
	}
	if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, sub); n != authn.MaxPasskeys {
		t.Errorf("alice has %d passkeys, want %d", n, authn.MaxPasskeys)
	}
}

func TestRenameMyPasskey(t *testing.T) {
	e := newTestEnv(t)
	sub, k, b := e.enrolled("alice")
	_, bk, _ := e.enrolled("bob")
	id := e.passkeyID(k.ID)

	if w := b.rename(id, "  Laptop  "); w.Code != http.StatusNoContent {
		t.Fatalf("rename: %d %s", w.Code, w.Body)
	}
	if got := b.myPasskeys().Passkeys[0].Name; got != "Laptop" {
		t.Errorf("name = %q", got)
	}
	if n := e.audited(sub, "passkey.renamed", sub, fmt.Sprintf("passkey=%d", id)); n != 1 {
		t.Errorf("%d passkey.renamed entries, want 1", n)
	}
	wantStatus(t, b.rename(id, " "), http.StatusBadRequest, codeInvalidPasskeyName)
	wantStatus(t, b.rename(e.passkeyID(bk.ID), "mine"), http.StatusNotFound, codeNotFound)
	wantStatus(t, b.rename(999, "mine"), http.StatusNotFound, codeNotFound)
	w := b.self(e.api.RenamePasskey, "PUT", "/api/passkeys/x", map[string]string{"name": "a"}, "id", "x")
	wantStatus(t, w, http.StatusNotFound, codeNotFound)
	w = b.self(e.api.RenamePasskey, "PUT", "/api/passkeys/1", map[string]any{"name": "a", "user": "bob"}, "id", strconv.FormatInt(id, 10))
	if w.Code != http.StatusBadRequest {
		t.Errorf("unknown field: %d, want 400", w.Code)
	}
	if got := b.myPasskeys().Passkeys[0].Name; got != "Laptop" {
		t.Errorf("name = %q after refused renames", got)
	}
}

// PRD §5.2: the last remaining passkey can't be removed.
func TestRemoveMyPasskey(t *testing.T) {
	e := newTestEnv(t)
	sub, k1, b := e.enrolled("alice")
	bob, bk, _ := e.enrolled("bob")
	id1 := strconv.FormatInt(e.passkeyID(k1.ID), 10)

	wantStatus(t, b.removeMine(id1), http.StatusConflict, codeLastPasskey)
	k2 := authntest.New(t, []byte(sub))
	id2 := b.addPasskey(k2)
	wantStatus(t, b.removeMine(strconv.FormatInt(e.passkeyID(bk.ID), 10)), http.StatusNotFound, codeNotFound)
	wantStatus(t, b.removeMine("abc"), http.StatusNotFound, codeNotFound)

	// Two more browsers signed in as alice (the lost device among them),
	// and one as bob.
	lost, other := e.browser(), e.browser()
	for _, l := range []struct {
		b *browser
		k *authntest.SoftKey
	}{{lost, k1}, {other, k2}} {
		if w := l.b.login(l.k); w.Code != http.StatusNoContent {
			t.Fatalf("login: %d %s", w.Code, w.Body)
		}
	}
	bobB := e.browser()
	if w := bobB.login(bk); w.Code != http.StatusNoContent {
		t.Fatalf("bob's login: %d %s", w.Code, w.Body)
	}

	if w := b.removeMine(id1); w.Code != http.StatusNoContent {
		t.Fatalf("remove: %d %s", w.Code, w.Body)
	}
	if n := e.audited(sub, "passkey.removed", sub, "passkey="+id1); n != 1 {
		t.Errorf("%d passkey.removed entries, want 1", n)
	}
	// PRD §5.2: alice's other sessions ended with it, in the same
	// transaction; the browser that removed it stays signed in.
	if !b.signedIn(sub) {
		t.Error("the browser that removed the passkey was signed out")
	}
	for _, o := range []*browser{lost, other} {
		if w := o.self(e.api.MyPasskeys, "GET", "/api/passkeys", nil); w.Code != http.StatusUnauthorized {
			t.Errorf("another browser of alice after the removal: %d, want 401", w.Code)
		}
	}
	if !bobB.signedIn(bob) {
		t.Error("bob's session ended")
	}
	if n := e.audited(sub, "session.ended", sub, "reason=passkey_removed count=2"); n != 1 {
		t.Errorf("%d session.ended reason=passkey_removed count=2 entries, want 1", n)
	}
	// The removed passkey no longer signs in; the other one does.
	if w := e.browser().login(k1); w.Code == http.StatusNoContent {
		t.Error("the removed passkey still signs in")
	}
	again := e.browser()
	if w := again.login(k2); w.Code != http.StatusNoContent {
		t.Errorf("the remaining passkey: %d %s", w.Code, w.Body)
	}
	// Now k2 is the last one, and the refusal ends no session.
	wantStatus(t, b.removeMine(strconv.FormatInt(id2, 10)), http.StatusConflict, codeLastPasskey)
	if !again.signedIn(sub) || !b.signedIn(sub) {
		t.Error("a refused removal ended a session")
	}
	if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, sub); n != 1 {
		t.Errorf("alice has %d passkeys, want 1", n)
	}
	if n := e.count(`SELECT count(*) FROM passkeys WHERE id = ?`, e.passkeyID(bk.ID)); n != 1 {
		t.Error("bob's passkey is gone")
	}
}

// A removal whose session ended after the guard checked it is 401 and
// changes nothing (PRD §5.2): the lost device's request was already past
// the guard when the user's removal of its passkey signed it out.
func TestRemovePasskeyAfterSessionEnded(t *testing.T) {
	e := newTestEnv(t)
	sub, k1, b := e.enrolled("alice")
	root, _, rb := e.enrolledAdmin("root")
	k2, k3 := authntest.New(t, []byte(sub)), authntest.New(t, []byte(sub))
	b.addPasskey(k2)
	b.addPasskey(k3)
	lost := e.browser()
	if w := lost.login(k1); w.Code != http.StatusNoContent {
		t.Fatalf("login: %d", w.Code)
	}
	if w := b.removeMine(itoa(e.passkeyID(k1.ID))); w.Code != http.StatusNoContent {
		t.Fatalf("remove: %d %s", w.Code, w.Body)
	}
	id2 := itoa(e.passkeyID(k2.ID))
	// The handlers as the guards would call them, with by already checked.
	self := func(w http.ResponseWriter, r *http.Request) { e.api.RemoveMyPasskey(w, r, audit.Actor{ID: sub}) }
	wantStatus(t, lost.send(self, "DELETE", "/api/passkeys/x", nil, "id", id2), http.StatusUnauthorized, codeSignIn)
	asAdmin := func(w http.ResponseWriter, r *http.Request) { e.api.RemovePasskey(w, r, audit.Actor{ID: root}) }
	e.exec(`DELETE FROM sessions WHERE user_sub = ?`, root) // the admin signed out meanwhile
	wantStatus(t, rb.send(asAdmin, "DELETE", "/api/admin/users/x/passkeys/y", nil, "sub", sub, "id", id2), http.StatusUnauthorized, codeSignIn)
	if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, sub); n != 2 {
		t.Errorf("alice has %d passkeys, want 2", n)
	}
	if !b.signedIn(sub) {
		t.Error("the real user was signed out")
	}
}

// Every request checks the session: once the user is disabled, or the
// session ended, My passkeys answers 401 and changes nothing.
func TestMyPasskeysNeedsLiveSession(t *testing.T) {
	e := newTestEnv(t)
	sub, k, b := e.enrolled("alice")
	e.enrolledAdmin("root")
	id := strconv.FormatInt(e.passkeyID(k.ID), 10)
	k2 := authntest.New(t, []byte(sub))
	opts := b.addBegin()
	cred := k2.Create(t, opts, testIssuer)

	e.write(func(ctx context.Context, tx *audit.Tx) error {
		return rbac.DisableUser(ctx, tx, cli, sub)
	})
	for _, w := range []*httptest.ResponseRecorder{
		b.self(e.api.MyPasskeys, "GET", "/api/passkeys", nil),
		b.self(e.api.RenamePasskey, "PUT", "/api/passkeys/"+id, map[string]string{"name": "x"}, "id", id),
		b.removeMine(id),
		b.self(e.api.AddPasskeyBegin, "POST", "/api/passkeys/begin", map[string]any{}),
	} {
		wantStatus(t, w, http.StatusUnauthorized, codeSignIn)
	}
	// The browser still holds the ceremony cookie, but no session.
	wantStatus(t, b.addFinish(cred), http.StatusUnauthorized, codeSignIn)
	if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, sub); n != 1 {
		t.Errorf("alice has %d passkeys, want 1", n)
	}
	if got := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ? AND name = 'x'`, sub); got != 0 {
		t.Error("renamed while disabled")
	}
}
