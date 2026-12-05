package api

import (
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"

	"github.com/rarugitu/iam/internal/authn/authntest"
)

// PRD §5.2: two removals of a user's last two passkeys at once (two admin
// tabs, or two My passkeys tabs) leave one passkey: one request gets 204,
// the other 409. One store has one connection, so this checks the
// end-to-end outcome; that the check and the delete hold the write lock
// together, across processes, is authn's TestRemoveLastTwoPasskeysConcurrent.
func TestRemoveLastTwoPasskeysAtOnce(t *testing.T) {
	for _, tc := range []struct {
		name  string
		admin bool
		msg   string
	}{
		{"admin", true, codeOnlyPasskey},
		{"self", false, codeLastPasskey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestEnv(t)
			root, _, rootB := e.enrolledAdmin("root")
			alice, k1, aliceB := e.enrolled("alice")
			k2 := authntest.New(t, []byte(alice))
			ids := []int64{e.passkeyID(k1.ID), aliceB.addPasskey(k2)}

			caller, actor, h := aliceB, alice, e.api.SignedIn(e.api.RemoveMyPasskey)
			if tc.admin {
				caller, actor, h = rootB, root, e.api.Admin(e.api.RemovePasskey)
			}
			// Requests are built here; the handlers alone run concurrently.
			reqs := make([]*http.Request, len(ids))
			for i, id := range ids {
				r := httptest.NewRequest(http.MethodDelete, testIssuer+"/api/passkeys/x", nil)
				r.SetPathValue("sub", alice)
				r.SetPathValue("id", strconv.FormatInt(id, 10))
				for _, c := range caller.cookies {
					r.AddCookie(&http.Cookie{Name: c.Name, Value: c.Value})
				}
				reqs[i] = r
			}
			ws := make([]*httptest.ResponseRecorder, len(ids))
			start := make(chan struct{})
			var wg sync.WaitGroup
			for i := range reqs {
				ws[i] = httptest.NewRecorder()
				wg.Go(func() {
					<-start
					h(ws[i], reqs[i])
				})
			}
			close(start)
			wg.Wait()

			removed := -1
			for i, w := range ws {
				if w.Code == http.StatusNoContent {
					if removed >= 0 {
						t.Fatal("both removals succeeded")
					}
					removed = i
				}
			}
			if removed < 0 {
				t.Fatalf("no removal succeeded: %d %s, %d %s", ws[0].Code, ws[0].Body, ws[1].Code, ws[1].Body)
			}
			kept := 1 - removed
			wantStatus(t, ws[kept], http.StatusConflict, tc.msg)
			if all, refused := e.count(`SELECT count(*) FROM passkeys WHERE user_sub = ?`, alice),
				e.count(`SELECT count(*) FROM passkeys WHERE id = ?`, ids[kept]); all != 1 || refused != 1 {
				t.Errorf("alice has %d passkeys, the refused one: %d; want exactly the refused one", all, refused)
			}
			details := "passkey=" + strconv.FormatInt(ids[removed], 10)
			if mine, all := e.audited(actor, "passkey.removed", alice, details),
				e.count(`SELECT count(*) FROM audit_log WHERE action = 'passkey.removed'`); mine != 1 || all != 1 {
				t.Errorf("%d passkey.removed entries, %d with %s; want exactly that one", all, mine, details)
			}
			n := int64(e.count(`SELECT count(*) FROM audit_log`))
			if err := e.log.Verify(t.Context(), e.store, 1, n); err != nil {
				t.Errorf("audit chain: %v", err)
			}
		})
	}
}
