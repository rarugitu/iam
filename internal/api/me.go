package api

import (
	"database/sql"
	"net/http"

	"github.com/rarugitu/iam/internal/rbac"
	"github.com/rarugitu/iam/internal/session"
)

// meResponse is the signed-in user as the UI's top bar (NAV §5.2), home
// routing (NAV §5.1) and My passkeys (NAV §5.9) need it, and nothing more.
type meResponse struct {
	Username string `json:"username"`
	// Admin is the role admin on client iam: it decides whether the bar
	// links to the admin pages. It is cosmetic; every admin request is
	// checked again (PRD §5.6, NAV §6).
	Admin bool `json:"admin"`
	// SessionEndsAt is when this session ends at the latest, in unix
	// seconds: its creation plus the absolute timeout (PRD §5.3). Idle
	// expiry can end it sooner.
	SessionEndsAt int64 `json:"session_ends_at"`
}

// Me is GET /api/me (NAV §5.3). It runs the same live-session check as the
// My passkeys handlers (401 without one), but takes the session itself, for
// its creation time. Reading it is not audited, and like every request that
// presents the session it counts as activity (PRD §5.3).
func (a *API) Me(w http.ResponseWriter, r *http.Request) {
	sess, ok := a.liveSession(w, r)
	if !ok {
		return
	}
	ctx := r.Context()
	resp := meResponse{SessionEndsAt: sess.CreatedAt.Add(session.AbsoluteTimeout).Unix()}
	if err := a.store.Read(ctx, func(tx *sql.Tx) error {
		u, err := rbac.GetUser(ctx, tx, sess.UserSub)
		if err != nil {
			return err
		}
		resp.Username = u.Username
		resp.Admin, err = rbac.IsAdmin(ctx, tx, sess.UserSub)
		return err
	}); err != nil {
		a.selfError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}
