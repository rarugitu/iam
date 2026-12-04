package oidc

import (
	"container/list"
	"crypto/rand"
	"encoding/base64"
	"strings"
	"sync"
	"time"
)

// PendingTTL is how long an authorization request waits for the user to
// sign in (PRD §7): a constant, not a setting.
const PendingTTL = 10 * time.Minute

// MaxPending caps the pending store (PRD §6: no rate limiting, so floods
// must not exhaust memory); when it is full, the oldest request is
// evicted. An entry is at most about 3.5 KB (a 2 KB redirect URI, 512-byte
// state and nonce), so the cap bounds the store to a few tens of MB.
const MaxPending = 10_000

// pendingIDSize is the number of random bytes in a pending request ID.
const pendingIDSize = 32

type pendingEntry struct {
	id      string
	req     authRequest
	created time.Time
}

// pendingStore holds authorization requests while the login page runs a
// passkey ceremony (PRD §7): in memory, valid for PendingTTL, capped at
// MaxPending, oldest first. It is safe for concurrent use.
type pendingStore struct {
	now func() time.Time

	mu    sync.Mutex
	byID  map[string]*list.Element
	order *list.List // of *pendingEntry, oldest first; one TTL, so also by expiry
}

func newPendingStore(now func() time.Time) *pendingStore {
	return &pendingStore{now: now, byID: make(map[string]*list.Element), order: list.New()}
}

// add stores req and returns its ID, which the login page carries in its
// URL. Expired entries are dropped first, then the oldest while full.
func (p *pendingStore) add(req authRequest) string {
	raw := make([]byte, pendingIDSize)
	rand.Read(raw) // crypto/rand.Read never fails (Go ≥ 1.24)
	id := base64.RawURLEncoding.EncodeToString(raw)
	now := p.now()

	p.mu.Lock()
	defer p.mu.Unlock()
	for e := p.order.Front(); e != nil; e = p.order.Front() {
		pe := e.Value.(*pendingEntry)
		if len(p.byID) < MaxPending && now.Before(pe.created.Add(PendingTTL)) {
			break
		}
		p.order.Remove(e)
		delete(p.byID, pe.id)
	}
	// Copy the strings: url.ParseQuery returns substrings of the raw query,
	// which would keep a request of up to 1 MB alive for each small entry.
	req.ClientID = strings.Clone(req.ClientID)
	req.RedirectURI = strings.Clone(req.RedirectURI)
	req.State = strings.Clone(req.State)
	req.Nonce = strings.Clone(req.Nonce)
	req.CodeChallenge = strings.Clone(req.CodeChallenge)
	req.HintSub = strings.Clone(req.HintSub)
	p.byID[id] = p.order.PushBack(&pendingEntry{id: id, req: req, created: now})
	return id
}

// take removes the request with the given ID and returns it with the time
// it was stored. It reports false for an unknown, used, evicted or expired
// ID.
func (p *pendingStore) take(id string) (authRequest, time.Time, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.byID[id]
	if !ok {
		return authRequest{}, time.Time{}, false
	}
	p.order.Remove(e)
	delete(p.byID, id)
	pe := e.Value.(*pendingEntry)
	if !p.now().Before(pe.created.Add(PendingTTL)) {
		return authRequest{}, time.Time{}, false
	}
	return pe.req, pe.created, true
}

// len returns the number of stored entries, expired ones included.
func (p *pendingStore) len() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.byID)
}
