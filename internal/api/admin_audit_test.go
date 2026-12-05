package api

import (
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net/http"
	"testing"

	"github.com/rarugitu/iam/internal/audit"
)

type auditPage struct {
	Entries []auditEntryJSON `json:"entries"`
	Next    int64            `json:"next"`
}

type auditStatus struct {
	First     int64  `json:"first"`
	Head      int64  `json:"head"`
	HeadHash  string `json:"head_hash"`
	OK        bool   `json:"ok"`
	BrokenSeq int64  `json:"broken_seq"`
	Reason    string `json:"reason"`
	Rekeyed   int64  `json:"rekeyed"`
}

func (e *testEnv) auditHead() int64 {
	e.t.Helper()
	return int64(e.count(`SELECT coalesce(max(seq), 0) FROM audit_log`))
}

func (e *testEnv) exec(query string, args ...any) {
	e.t.Helper()
	if err := e.store.Write(e.t.Context(), func(tx *sql.Tx) error {
		_, err := tx.ExecContext(e.t.Context(), query, args...)
		return err
	}); err != nil {
		e.t.Fatal(err)
	}
}

// PRD §5.7: the viewer pages through the whole log, newest first, with
// usernames for user actors and targets.
func TestListAudit(t *testing.T) {
	e := newTestEnv(t)
	adminSub, _, b := e.enrolledAdmin("root")
	e.write(func(ctx context.Context, tx *audit.Tx) error {
		for i := range 2*auditPageSize + 3 {
			if err := tx.Record(ctx, cli, "user.edited", adminSub, fmt.Sprint("n=", i)); err != nil {
				return err
			}
		}
		return nil
	})
	head := e.auditHead()
	var got []auditEntryJSON
	path := "/api/admin/audit"
	pages := 0
	for {
		w := b.admin(e.api.ListAudit, http.MethodGet, path, nil)
		if w.Code != http.StatusOK {
			t.Fatalf("GET %s: %d %s", path, w.Code, w.Body)
		}
		p := decode[auditPage](t, w)
		if len(p.Entries) > auditPageSize {
			t.Fatalf("page of %d entries", len(p.Entries))
		}
		got = append(got, p.Entries...)
		pages++
		if p.Next == 0 {
			break
		}
		path = fmt.Sprintf("/api/admin/audit?before=%d", p.Next)
	}
	if int64(len(got)) != head || pages != int(head+auditPageSize-1)/auditPageSize {
		t.Fatalf("%d entries in %d pages, want %d", len(got), pages, head)
	}
	for i, en := range got {
		if en.Seq != head-int64(i) {
			t.Fatalf("entry %d has seq %d, want %d", i, en.Seq, head-int64(i))
		}
	}
	newest := got[0]
	if newest.Actor != "cli" || newest.ActorName != "" || newest.Action != "user.edited" ||
		newest.Target != adminSub || newest.TargetName != "root" || newest.Details != fmt.Sprint("n=", 2*auditPageSize+2) ||
		newest.Time != e.clock.Unix() {
		t.Errorf("newest entry = %+v", newest)
	}
	// The admin's own login names them as actor.
	var login *auditEntryJSON
	for i := range got {
		if got[i].Action == "login.succeeded" || got[i].Action == "user.enrolled" {
			login = &got[i]
			break
		}
	}
	if login == nil || login.Actor != adminSub || login.ActorName != "root" {
		t.Errorf("enrollment entry = %+v", login)
	}
}

func TestListAuditLastPage(t *testing.T) {
	e := newTestEnv(t)
	_, _, b := e.enrolledAdmin("root")
	head := e.auditHead()
	p := decode[auditPage](t, b.admin(e.api.ListAudit, http.MethodGet, fmt.Sprintf("/api/admin/audit?before=%d", head), nil))
	if len(p.Entries) != int(head-1) || p.Next != 0 {
		t.Errorf("before=head: %d entries, next %d", len(p.Entries), p.Next)
	}
	p = decode[auditPage](t, b.admin(e.api.ListAudit, http.MethodGet, "/api/admin/audit?before=1", nil))
	if p.Entries == nil || len(p.Entries) != 0 || p.Next != 0 {
		t.Errorf("before=1: %+v", p)
	}
}

func TestListAuditBadBefore(t *testing.T) {
	e := newTestEnv(t)
	_, _, b := e.enrolledAdmin("root")
	for _, before := range []string{"0", "-1", "x", "1.5", "99999999999999999999"} {
		w := b.admin(e.api.ListAudit, http.MethodGet, "/api/admin/audit?before="+before, nil)
		if w.Code != http.StatusBadRequest || decode[errorBody](t, w).Error != codeInvalidBefore {
			t.Errorf("before=%s: %d %s", before, w.Code, w.Body)
		}
	}
}

// Only admins read the log or its status.
func TestAuditNeedsAdmin(t *testing.T) {
	e := newTestEnv(t)
	_, _, b := e.enrolled("user")
	anon := e.browser()
	for name, h := range map[string]AdminHandler{"list": e.api.ListAudit, "status": e.api.AuditStatus} {
		if w := b.admin(h, http.MethodGet, "/api/admin/audit", nil); w.Code != http.StatusForbidden {
			t.Errorf("%s as non-admin: %d", name, w.Code)
		}
		if w := anon.admin(h, http.MethodGet, "/api/admin/audit", nil); w.Code != http.StatusUnauthorized {
			t.Errorf("%s without a session: %d", name, w.Code)
		}
	}
}

// PRD §5.8: the viewer shows the verification result and the head hash
// to compare with the slog witness.
func TestAuditStatus(t *testing.T) {
	e := newTestEnv(t)
	_, _, b := e.enrolledAdmin("root")
	status := func() auditStatus {
		t.Helper()
		w := b.admin(e.api.AuditStatus, http.MethodGet, "/api/admin/audit/verification", nil)
		if w.Code != http.StatusOK {
			t.Fatalf("status: %d %s", w.Code, w.Body)
		}
		return decode[auditStatus](t, w)
	}
	head := e.auditHead()
	var hash []byte
	if err := e.store.Read(t.Context(), func(tx *sql.Tx) error {
		return tx.QueryRowContext(t.Context(), `SELECT hash FROM audit_log WHERE seq = ?`, head).Scan(&hash)
	}); err != nil {
		t.Fatal(err)
	}
	if st := status(); !st.OK || st.First != 1 || st.Head != head || st.HeadHash != hex.EncodeToString(hash) ||
		st.BrokenSeq != 0 || st.Reason != "" {
		t.Errorf("intact: %+v", st)
	}
	// Verification is incremental: an entry the last check verified is
	// not reread, but one deleted shows at once.
	e.exec(`DELETE FROM audit_log WHERE seq = 1`)
	if st := status(); st.OK || st.Head != head || st.BrokenSeq != 1 || st.Reason != audit.FailMissing {
		t.Errorf("deleted entry: %+v", st)
	}
}

// PRD §5.8: after a master-key replacement, the viewer says up to which
// entry the log was written under the replaced key, and verification
// starts at the audit.rekeyed anchor.
func TestAuditStatusRekeyed(t *testing.T) {
	e := newTestEnv(t)
	_, _, b := e.enrolledAdmin("root")
	// The entries so far stand for ones written under a replaced key,
	// which the CLI would have seen in the signing keys (keyReplaced).
	e.exec(`UPDATE audit_log SET hash = zeroblob(32)`)
	last := e.auditHead()
	if err := e.log.Write(t.Context(), e.store, func(tx *audit.Tx) error {
		_, err := tx.Rekey(t.Context(), audit.Actor{ID: audit.ActorCLI}, true)
		return err
	}); err != nil {
		t.Fatal(err)
	}
	w := b.admin(e.api.AuditStatus, http.MethodGet, "/api/admin/audit/verification", nil)
	if w.Code != http.StatusOK {
		t.Fatalf("status: %d %s", w.Code, w.Body)
	}
	if st := decode[auditStatus](t, w); !st.OK || st.Rekeyed != last || st.First != last+1 || st.Head < last+1 {
		t.Errorf("after rekeying: %+v, want verified from %d, rekeyed %d", st, last+1, last)
	}
}
