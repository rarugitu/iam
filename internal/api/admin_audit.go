package api

import (
	"database/sql"
	"encoding/hex"
	"net/http"
	"strconv"

	"github.com/rarugitu/iam/internal/audit"
)

// The admin audit viewer API (PRD §5.7, §5.8): pages of entries, newest
// first, and the chain's verification status. Reading the log is not an
// audited event.

// auditPageSize is how many entries one page holds.
const auditPageSize = 50

type auditEntryJSON struct {
	Seq        int64  `json:"seq"`
	Time       int64  `json:"time"` // unix seconds
	Actor      string `json:"actor"`
	ActorName  string `json:"actor_name,omitempty"`
	Action     string `json:"action"`
	Target     string `json:"target"`
	TargetName string `json:"target_name,omitempty"`
	ClientIP   string `json:"client_ip"`
	Details    string `json:"details"`
}

// ListAudit handles GET /api/admin/audit?before=<seq>: up to auditPageSize
// entries older than before (the newest without it), newest first. Next
// is the before value of the following page, 0 on the last page.
func (a *API) ListAudit(w http.ResponseWriter, r *http.Request, _ audit.Actor) {
	ctx := r.Context()
	var before int64
	if v := r.URL.Query().Get("before"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil || n < 1 {
			writeError(w, http.StatusBadRequest, codeInvalidBefore)
			return
		}
		before = n
	}
	var entries []audit.Listed
	if err := a.store.Read(ctx, func(tx *sql.Tx) error {
		var err error
		// One more than a page tells whether another page follows.
		entries, err = audit.List(ctx, tx, before, auditPageSize+1)
		return err
	}); err != nil {
		a.internalError(w, r, err)
		return
	}
	resp := struct {
		Entries []auditEntryJSON `json:"entries"`
		Next    int64            `json:"next"`
	}{Entries: []auditEntryJSON{}}
	if len(entries) > auditPageSize {
		entries = entries[:auditPageSize]
		resp.Next = entries[len(entries)-1].Seq
	}
	for _, e := range entries {
		resp.Entries = append(resp.Entries, auditEntryJSON{
			Seq: e.Seq, Time: e.Time, Actor: e.Actor, ActorName: e.ActorName, Action: e.Action,
			Target: e.Target, TargetName: e.TargetName, ClientIP: e.ClientIP, Details: e.Details,
		})
	}
	writeJSON(w, http.StatusOK, resp)
}

// AuditStatus handles GET /api/admin/audit/verification: verifies the
// chain up to its newest entry, incrementally (audit.Log.Check), and
// reports the result. First is where verification starts: entries before
// it were pruned or, when Rekeyed is set, written under a replaced master
// key up to Rekeyed, so they can't be verified (PRD §5.8). HeadHash lets the admin compare the newest entry with the
// slog witness copy, which is how removal of the newest entries shows
// after a restart (PRD §5.8); while the server runs, Check itself reports
// the removal of entries it verified.
func (a *API) AuditStatus(w http.ResponseWriter, r *http.Request, _ audit.Actor) {
	st, err := a.log.Check(r.Context(), a.store)
	if err != nil {
		a.internalError(w, r, err)
		return
	}
	resp := struct {
		First    int64  `json:"first"` // 0 when the log is empty
		Head     int64  `json:"head"`
		HeadHash string `json:"head_hash"`
		OK       bool   `json:"ok"`
		// BrokenSeq and Reason name the first entry that fails, when !OK:
		// Reason is one of audit's Fail* codes, which the UI says in the
		// page's language (LANG §5.4).
		BrokenSeq int64  `json:"broken_seq,omitempty"`
		Reason    string `json:"reason,omitempty"`
		Rekeyed   int64  `json:"rekeyed,omitempty"`
	}{First: st.First, Head: st.Head, HeadHash: hex.EncodeToString(st.HeadHash), OK: st.Broken == nil, Rekeyed: st.Rekeyed}
	if st.Broken != nil {
		resp.BrokenSeq, resp.Reason = st.Broken.Seq, st.Broken.Code
	}
	writeJSON(w, http.StatusOK, resp)
}
