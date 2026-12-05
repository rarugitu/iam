package api

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"github.com/rarugitu/iam/internal/audit"
	"github.com/rarugitu/iam/internal/authn/authntest"
	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/session"
)

// The guards (SignedIn, Admin) check a request in transactions of their
// own, before the handler's. These tests are about what happens in between:
// a change is refused, in the transaction that would make it, once the
// session that passed the guard is gone or its admin is no longer one
// (selfWrite, adminWrite; PRD §5.2, §5.3, §5.6).

// PRD §5.2: re-enrollment deletes all of the user's passkeys and sessions
// and leaves only the passkey it registers. A stolen session whose
// add-passkey request passed the guard a moment before must not store its
// passkey afterwards, or the thief would keep the account. The same holds
// when an admin ends the sessions or the session is signed out.
func TestAddPasskeyAfterSessionEnded(t *testing.T) {
	for _, tc := range []struct {
		name string
		end  func(e *testEnv, sub string)
	}{
		{"the owner re-enrolled", func(e *testEnv, sub string) {
			e.browser().enroll(e.issue(sub), authntest.New(e.t, []byte(sub)))
		}},
		{"an admin ended the sessions", func(e *testEnv, sub string) {
			e.write(func(ctx context.Context, tx *audit.Tx) error {
				_, err := session.EndAll(ctx, tx, cli, sub, "admin")
				return err
			})
		}},
		{"signed out", func(e *testEnv, sub string) {
			e.exec(`DELETE FROM sessions WHERE user_sub = ?`, sub)
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			sub, k, _ := e.enrolled("alice")
			thief := e.browser()
			if w := thief.login(k); w.Code != http.StatusNoContent {
				t.Fatalf("login: %d", w.Code)
			}
			planted := authntest.New(t, []byte(sub))
			cred := planted.Create(t, thief.addBegin(), testIssuer)

			tc.end(e, sub)
			before := e.dump()
			// The handler as the guard would call it, with by already checked.
			finish := func(w http.ResponseWriter, r *http.Request) { e.api.AddPasskeyFinish(w, r, audit.Actor{ID: sub}) }
			w := thief.send(finish, "POST", "/api/passkeys/finish",
				map[string]any{"credential": json.RawMessage(cred), "name": testPasskeyName})
			wantStatus(t, w, http.StatusUnauthorized, codeSignIn)
			if got := e.dump(); got != before {
				t.Errorf("a request past the guard changed state after the session ended:\n%s\nbefore:\n%s", got, before)
			}
			if w := e.browser().login(planted); w.Code != http.StatusBadRequest {
				t.Errorf("sign-in with the passkey that must not exist: %d %s", w.Code, w.Body)
			}
		})
	}
}

// The same as a race through the real guard: add-passkey requests of a
// stolen session run while the owner's re-enrollment commits. Whichever
// commits first, the account ends with exactly the re-enrolled passkey:
// an add that came first is deleted by the re-enrollment, one that came
// after is refused.
func TestReenrollLeavesNoRacedPasskey(t *testing.T) {
	const rounds, thieves = 25, 8
	for round := range rounds {
		e := newTestEnv(t)
		sub, k, _ := e.enrolled("alice")
		stolen := e.browser()
		if w := stolen.login(k); w.Code != http.StatusNoContent {
			t.Fatalf("login: %d", w.Code)
		}
		// Each request has its own ceremony; all present the stolen session.
		// The requests are built here; the handlers alone run concurrently.
		newRequest := func(path string, cookies map[string]*http.Cookie, body map[string]any) *http.Request {
			raw, err := json.Marshal(body)
			if err != nil {
				t.Fatal(err)
			}
			r := httptest.NewRequest(http.MethodPost, testIssuer+path, bytes.NewReader(raw))
			r.Header.Set("Content-Type", "application/json")
			for _, c := range cookies {
				r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
			}
			return r
		}
		var reqs []*http.Request
		var handlers []http.HandlerFunc
		for range thieves {
			b := e.browser()
			b.cookies[session.CookieName] = stolen.cookies[session.CookieName]
			cred := authntest.New(t, []byte(sub)).Create(t, b.addBegin(), testIssuer)
			reqs = append(reqs, newRequest("/api/passkeys/finish", b.cookies,
				map[string]any{"credential": json.RawMessage(cred), "name": testPasskeyName}))
			handlers = append(handlers, e.api.SignedIn(e.api.AddPasskeyFinish))
		}
		owner, fresh, token := e.browser(), authntest.New(t, []byte(sub)), e.issue(sub)
		_, begun := owner.begin(token)
		if begun == nil {
			t.Fatal("re-enroll begin failed")
		}
		reqs = append(reqs, newRequest("/api/enroll/finish", owner.cookies, map[string]any{
			"token": token, "credential": json.RawMessage(fresh.Create(t, &begun.Options, testIssuer)), "name": testPasskeyName}))
		handlers = append(handlers, e.api.EnrollFinish)

		ws := make([]*httptest.ResponseRecorder, len(reqs))
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i := range reqs {
			ws[i] = httptest.NewRecorder()
			wg.Go(func() {
				<-start
				handlers[i](ws[i], reqs[i])
			})
		}
		close(start)
		wg.Wait()

		if w := ws[len(ws)-1]; w.Code != http.StatusNoContent {
			t.Fatalf("round %d: re-enroll: %d %s", round, w.Code, w.Body)
		}
		if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, sub); n != 1 {
			t.Fatalf("round %d: %d passkeys after re-enrollment, want only the new one", round, n)
		}
		if n := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ? AND credential_id = ?`, sub, fresh.ID); n != 1 {
			t.Fatalf("round %d: the remaining passkey is not the re-enrolled one", round)
		}
		if stolen.signedIn(sub) {
			t.Fatalf("round %d: the stolen session survived", round)
		}
	}
}

// A rename from a session that ended since the guard changes nothing
// either (removal: TestRemovePasskeyAfterSessionEnded).
func TestRenamePasskeyAfterSessionEnded(t *testing.T) {
	e := newTestEnv(t)
	sub, k, b := e.enrolled("alice")
	id := itoa(e.passkeyID(k.ID))
	e.exec(`DELETE FROM sessions WHERE user_sub = ?`, sub)
	before := e.dump()
	rename := func(w http.ResponseWriter, r *http.Request) { e.api.RenamePasskey(w, r, audit.Actor{ID: sub}) }
	wantStatus(t, b.send(rename, "PUT", "/api/passkeys/x", map[string]string{"name": "renamed"}, "id", id),
		http.StatusUnauthorized, codeSignIn)
	if got := e.dump(); got != before {
		t.Errorf("a rename past the guard changed state:\n%s\nbefore:\n%s", got, before)
	}
}

// PRD §5.6: admin is checked on every request, and §5.3: sessions are
// instantly revocable. An admin request that passed the guard changes
// nothing once, before its own transaction, the admin lost the role, was
// disabled or deleted, or the session ended; and it adds no audit entry.
// Every admin handler that writes is here.
func TestAdminChangeAfterGuard(t *testing.T) {
	for _, ev := range []struct {
		name   string
		happen func(ctx context.Context, tx *audit.Tx, root string) error
		status int
		msg    string
	}{
		{"role revoked", func(ctx context.Context, tx *audit.Tx, root string) error {
			return rbac.RevokeRole(ctx, tx, cli, root, rbac.IAMClient, rbac.AdminRole)
		}, http.StatusForbidden, codeNotAdmin},
		{"disabled", func(ctx context.Context, tx *audit.Tx, root string) error {
			return rbac.DisableUser(ctx, tx, cli, root)
		}, http.StatusUnauthorized, codeSignIn},
		{"deleted", func(ctx context.Context, tx *audit.Tx, root string) error {
			return rbac.DeleteUser(ctx, tx, cli, root)
		}, http.StatusUnauthorized, codeSignIn},
		{"sessions ended", func(ctx context.Context, tx *audit.Tx, root string) error {
			_, err := session.EndAll(ctx, tx, cli, root, "admin")
			return err
		}, http.StatusUnauthorized, codeSignIn},
	} {
		t.Run(ev.name, func(t *testing.T) {
			e := newTestEnv(t)
			root, _, rb := e.enrolledAdmin("root")
			e.enrolledAdmin("boss") // root is not the last admin
			victim, vk, _ := e.enrolled("victim")
			second := authntest.New(t, []byte(victim))
			e.write(func(ctx context.Context, tx *audit.Tx) error {
				// A second passkey, so removing one is not refused as the last.
				_, err := tx.ExecContext(ctx, `INSERT INTO passkeys (credential_id, user_sub, public_key,
					sign_count, backup_eligible, name, created_at) VALUES (?, ?, x'00', 0, 0, 'second', 0)`, second.ID, victim)
				return err
			})
			e.registerApp()
			e.write(func(ctx context.Context, tx *audit.Tx) error {
				if err := rbac.AddRedirectURI(ctx, tx, cli, "app", rbac.KindPostLogout, "https://app.example.com/bye"); err != nil {
					return err
				}
				if err := rbac.CreateRole(ctx, tx, cli, "app", "reader"); err != nil {
					return err
				}
				if err := rbac.CreateRole(ctx, tx, cli, "app", "writer"); err != nil {
					return err
				}
				return rbac.GrantRole(ctx, tx, cli, victim, "app", "reader")
			})

			e.write(func(ctx context.Context, tx *audit.Tx) error { return ev.happen(ctx, tx, root) })
			before := e.dump()
			clients := func() string {
				return e.dumpRows(`SELECT client_id FROM clients ORDER BY client_id`,
					`SELECT client_id || '|' || kind || '|' || uri FROM redirect_uris ORDER BY 1`,
					`SELECT client_id || '|' || name FROM roles ORDER BY 1`,
					`SELECT user_sub || '|' || role_id FROM user_roles ORDER BY 1`,
					`SELECT sub || '|' || description FROM users ORDER BY 1`)
			}
			clientsBefore := clients()

			by := audit.Actor{ID: root}
			id := itoa(e.passkeyID(vk.ID))
			for _, req := range []struct {
				name string
				h    AdminHandler
				path string
				body any
				role string
			}{
				{"create user", e.api.CreateUser, "/x", map[string]string{"username": "evil"}, ""},
				{"description", e.api.SetDescription, "/x", map[string]string{"description": "pwned"}, ""},
				{"disable", e.api.DisableUser, "/x", nil, ""},
				{"enable", e.api.EnableUser, "/x", nil, ""},
				{"delete user", e.api.DeleteUser, "/x", nil, ""},
				{"link", e.api.IssueLink, "/x", nil, ""},
				{"remove passkey", e.api.RemovePasskey, "/x", nil, ""},
				{"end sessions", e.api.EndSessions, "/x", nil, ""},
				{"grant role", e.api.GrantRole, "/x", nil, "writer"},
				{"revoke role", e.api.RevokeRole, "/x", nil, "reader"},
				{"create client", e.api.CreateClient, "/x", map[string]string{"client_id": "evil"}, ""},
				{"delete client", e.api.DeleteClient, "/x", nil, ""},
				{"add redirect URI", e.api.AddURI(rbac.KindLogin), "/x", map[string]string{"uri": "https://evil.example.com/cb"}, ""},
				{"remove redirect URI", e.api.RemoveURI(rbac.KindLogin), uriPath(rbac.KindLogin, appCB), nil, ""},
				{"add post-logout URI", e.api.AddURI(rbac.KindPostLogout), "/x", map[string]string{"uri": "https://evil.example.com/bye"}, ""},
				{"remove post-logout URI", e.api.RemoveURI(rbac.KindPostLogout), uriPath(rbac.KindPostLogout, "https://app.example.com/bye"), nil, ""},
				{"create role", e.api.CreateRole, "/x", map[string]string{"name": "evil"}, ""},
				{"rename role", e.api.RenameRole, "/x", map[string]string{"name": "evil"}, "reader"},
				{"delete role", e.api.DeleteRole, "/x", nil, "reader"},
			} {
				// The handler as the guard would call it, with by already checked.
				h := func(w http.ResponseWriter, r *http.Request) { req.h(w, r, by) }
				w := rb.send(h, "POST", req.path, req.body, "sub", victim, "id", id, "client", "app", "role", req.role)
				if w.Code != ev.status || errorMessage(t, w) != ev.msg {
					t.Errorf("%s: %d %s, want %d %q", req.name, w.Code, w.Body, ev.status, ev.msg)
				}
			}
			if got := e.dump(); got != before {
				t.Errorf("an admin request past the guard changed state or was audited:\n%s\nbefore:\n%s", got, before)
			}
			if got := clients(); got != clientsBefore {
				t.Errorf("an admin request past the guard changed clients, roles or users:\n%s\nbefore:\n%s", got, clientsBefore)
			}
		})
	}
}
