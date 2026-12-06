package oidc

import (
	"container/list"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// PendingTTL is how long an authorization request waits for the user to
// sign in (PRD §7): a constant, not a setting.
const PendingTTL = 10 * time.Minute

// MaxPending and MaxPendingBytes cap the pending store (PRD §6: no rate
// limiting, so floods must not exhaust memory); when either is reached,
// the oldest requests are evicted. An entry is at most about 10.5 KB (a
// 2 KB redirect URI, 4 KB state and nonce), so the count alone would allow
// about 100 MB; the byte cap keeps the store to a few tens of MB however
// large the entries are.
const (
	MaxPending      = 10_000
	MaxPendingBytes = 32 << 20
)

// pendingBusyFor is how long after the store last had to drop a live
// request to make room a request that can't be resumed gets the "busy"
// error page instead of "expired", and the least time between two log lines about
// dropped requests. With iam's few thousand users the caps are reached
// only by a flood of /authorize requests (owner request of 6 December
// 2026: tell people while that happens).
const pendingBusyFor = time.Minute

// pendingOverhead approximates what an entry costs besides its strings:
// the map slot, the list element and the entry itself, browser hash
// included.
const pendingOverhead = 288

// pendingIDSize is the number of random bytes in a pending request ID.
const pendingIDSize = 32

// BrowserCookieName binds pending authorization requests to the browser
// that sent them to /authorize (PRD §5.2's ceremony binding, applied to
// §5.4's login page; RFC 9700 §4.7). Without it, whoever learns a
// /login?request=<id> URL could sign in with their own passkey on someone
// else's request and get a code for that request's PKCE challenge and
// state (login CSRF). The value is per browser, not per request, so
// several tabs or apps can wait on the login page at once. The __Host-
// prefix makes browsers refuse it unless it is Secure, has Path=/ and no
// Domain. SameSite=Lax lets top-level GET navigations to /authorize carry
// it, so tabs keep sharing one value. A cross-site POST to /authorize
// carries no Lax cookie, so it gets a new value that replaces the old one,
// and requests other tabs left pending then end on the expired-request
// page (PLAN M2.R6 turns such POSTs into GETs).
const BrowserCookieName = "__Host-iam_authorize"

// browserIDSize is the number of random bytes in a BrowserCookieName value
// (iam-conventions: bearer secrets are 32 random bytes, base64url).
const browserIDSize = 32

type pendingEntry struct {
	id      string
	req     authRequest
	browser [sha256.Size]byte // SHA-256 of the browser cookie's value
	created time.Time
	size    int // entrySize, counted in pendingStore.bytes

	// heldFor and authTime are set by hold: the user who signed in on the
	// login page for this request, and when, while the page shows the
	// single-passkey nudge (PRD §5.2).
	heldFor  string
	authTime time.Time
}

// entrySize is what an entry for req with ID id counts against
// MaxPendingBytes.
func entrySize(id string, req authRequest) int {
	return pendingOverhead + len(id) + len(req.ClientID) + len(req.RedirectURI) + len(req.State) +
		len(req.Nonce) + len(req.Scope) + len(req.CodeChallenge) + len(req.HintSub)
}

// pendingStore holds authorization requests while the login page runs a
// passkey ceremony (PRD §7): in memory, valid for PendingTTL, capped at
// MaxPending entries and MaxPendingBytes, oldest first. It is safe for
// concurrent use.
type pendingStore struct {
	now    func() time.Time
	logger *slog.Logger

	mu    sync.Mutex
	byID  map[string]*list.Element
	order *list.List // of *pendingEntry, oldest first; one TTL, so also by expiry
	bytes int        // sum of the entries' sizes
	// Live requests dropped to make room: how many since the last log
	// line, when the last one was, and when that line was written.
	dropped    int
	lastDrop   time.Time
	lastLogged time.Time
}

// newPendingStore returns an empty store. logger gets a warning, at most
// once per pendingBusyFor, while live requests are dropped to make room.
func newPendingStore(now func() time.Time, logger *slog.Logger) *pendingStore {
	return &pendingStore{now: now, logger: logger, byID: make(map[string]*list.Element), order: list.New()}
}

// add stores req for the browser whose cookie hashes to browser and
// returns its ID, which the login page carries in its URL. Expired entries
// are dropped first, then the oldest until the new entry fits both caps;
// those are live, which is recorded for busy and logged at most once per
// pendingBusyFor, with how many were dropped since the last line and how
// long the last one had waited.
func (p *pendingStore) add(req authRequest, browser [sha256.Size]byte) string {
	raw := make([]byte, pendingIDSize)
	rand.Read(raw) // crypto/rand.Read never fails (Go ≥ 1.24)
	id := base64.RawURLEncoding.EncodeToString(raw)
	now := p.now()

	// Copy the strings: url.ParseQuery returns substrings of the raw query,
	// which would keep a request of up to 1 MB alive for each small entry.
	req.ClientID = strings.Clone(req.ClientID)
	req.RedirectURI = strings.Clone(req.RedirectURI)
	req.State = strings.Clone(req.State)
	req.Nonce = strings.Clone(req.Nonce)
	req.CodeChallenge = strings.Clone(req.CodeChallenge)
	req.HintSub = strings.Clone(req.HintSub)
	size := entrySize(id, req)

	p.mu.Lock()
	var lasted time.Duration
	droppedNow := false
	for e := p.order.Front(); e != nil; e = p.order.Front() {
		pe := e.Value.(*pendingEntry)
		live := now.Before(pe.created.Add(PendingTTL))
		if len(p.byID) < MaxPending && p.bytes+size <= MaxPendingBytes && live {
			break
		}
		p.remove(e)
		if live {
			lasted, droppedNow = now.Sub(pe.created), true
			p.dropped++
			p.lastDrop = now
		}
	}
	dropped := 0
	if droppedNow && (p.lastLogged.IsZero() || now.Sub(p.lastLogged) >= pendingBusyFor) {
		dropped, p.dropped, p.lastLogged = p.dropped, 0, now
	}
	p.byID[id] = p.order.PushBack(&pendingEntry{id: id, req: req, browser: browser, created: now, size: size})
	p.bytes += size
	p.mu.Unlock()
	if dropped > 0 {
		p.logger.Warn("authorization requests dropped: the pending store is full, most likely a flood of /authorize requests",
			"dropped", dropped, "lasted", lasted.Round(100*time.Millisecond).String())
	}
	return id
}

// busy reports whether the store has dropped live requests to make room
// within pendingBusyFor: a request that can't be found then most likely
// was pushed out by a flood. It doesn't look at any one request, so its
// answer tells nothing about whether a given ID is still pending (another
// browser's, say).
func (p *pendingStore) busy() bool {
	now := p.now()
	p.mu.Lock()
	defer p.mu.Unlock()
	return !p.lastDrop.IsZero() && now.Sub(p.lastDrop) < pendingBusyFor
}

// take removes the request with the given ID and returns it, if it was
// stored for the browser whose cookie hashes to browser. It reports false
// for an unknown, used, evicted or expired ID, and for another browser's
// request, which stays pending so its own browser can still finish it.
func (p *pendingStore) take(id string, browser [sha256.Size]byte) (authRequest, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pe, ok := p.find(id, browser)
	if !ok {
		return authRequest{}, false
	}
	p.remove(p.byID[id])
	return pe.req, true
}

// peek returns the request with the given ID, if it waits for browser,
// and leaves it pending. It reports false where take would.
func (p *pendingStore) peek(id string, browser [sha256.Size]byte) (authRequest, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pe, ok := p.find(id, browser)
	if !ok {
		return authRequest{}, false
	}
	return pe.req, true
}

// hold records that sub signed in at authTime on the login page opened
// for the request with the given ID, and keeps the request pending, so the
// page can show the single-passkey nudge before the code is issued (PRD
// §5.2). The request then waits PendingTTL from now, as the user is being
// waited for again, and moves to the back of the eviction order. It
// reports false where take would, and for a request with max_age: its
// auth_time must not age while the user reads the nudge, or the app's
// max_age check could refuse the ID token.
func (p *pendingStore) hold(id string, browser [sha256.Size]byte, sub string, authTime time.Time) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	pe, ok := p.find(id, browser)
	if !ok || pe.req.MaxAge >= 0 {
		return false
	}
	pe.heldFor, pe.authTime = sub, authTime
	pe.created = p.now()
	p.order.MoveToBack(p.byID[id])
	return true
}

// takeHeld is take for a request that hold recorded a login for: it also
// requires that login to be sub's, and returns its auth_time. A request
// nobody signed in for on the login page, or someone else did, stays
// pending, and takeHeld reports false: a session alone never satisfies a
// request that was sent to the login page (prompt=login, max_age,
// id_token_hint).
func (p *pendingStore) takeHeld(id string, browser [sha256.Size]byte, sub string) (authRequest, time.Time, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	pe, ok := p.find(id, browser)
	if !ok || pe.heldFor == "" || pe.heldFor != sub {
		return authRequest{}, time.Time{}, false
	}
	p.remove(p.byID[id])
	return pe.req, pe.authTime, true
}

// find returns the live entry with the given ID if it was stored for
// browser; an expired one is dropped. p.mu must be held.
func (p *pendingStore) find(id string, browser [sha256.Size]byte) (*pendingEntry, bool) {
	e, ok := p.byID[id]
	if !ok {
		return nil, false
	}
	pe := e.Value.(*pendingEntry)
	if subtle.ConstantTimeCompare(pe.browser[:], browser[:]) != 1 {
		return nil, false
	}
	if !p.now().Before(pe.created.Add(PendingTTL)) {
		p.remove(e)
		return nil, false
	}
	return pe, true
}

// remove drops e from the store and returns its entry; p.mu must be held.
func (p *pendingStore) remove(e *list.Element) *pendingEntry {
	pe := p.order.Remove(e).(*pendingEntry)
	delete(p.byID, pe.id)
	p.bytes -= pe.size
	return pe
}

// size returns the stored entries' total size, expired ones included.
func (p *pendingStore) size() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.bytes
}

// len returns the number of stored entries, expired ones included.
func (p *pendingStore) len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.byID)
}

// browserKey returns the hash of r's browser cookie, and false when r has
// none. Only the canonical encoding of exactly browserIDSize bytes counts.
func browserKey(r *http.Request) ([sha256.Size]byte, bool) {
	c, err := r.Cookie(BrowserCookieName)
	if err != nil {
		return [sha256.Size]byte{}, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(c.Value)
	if err != nil || len(raw) != browserIDSize {
		return [sha256.Size]byte{}, false
	}
	return sha256.Sum256(raw), true
}

// bindBrowser returns the hash of r's browser cookie, creating a new value
// when r has no valid one, and sets the cookie on w so that it lives
// PendingTTL from now, as long as the request about to be stored.
func bindBrowser(w http.ResponseWriter, r *http.Request) [sha256.Size]byte {
	value := ""
	if c, err := r.Cookie(BrowserCookieName); err == nil {
		value = c.Value
	}
	key, ok := browserKey(r)
	if !ok {
		raw := make([]byte, browserIDSize)
		rand.Read(raw) // crypto/rand.Read never fails (Go ≥ 1.24)
		value = base64.RawURLEncoding.EncodeToString(raw)
		key = sha256.Sum256(raw)
	}
	http.SetCookie(w, &http.Cookie{
		Name:     BrowserCookieName,
		Value:    value,
		Path:     "/",
		MaxAge:   int(PendingTTL / time.Second),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	return key
}
