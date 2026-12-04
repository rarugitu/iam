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

// pendingOverhead approximates what an entry costs besides its strings:
// the map slot, the list element and the entry itself.
const pendingOverhead = 256

// pendingIDSize is the number of random bytes in a pending request ID.
const pendingIDSize = 32

type pendingEntry struct {
	id      string
	req     authRequest
	created time.Time
	size    int // entrySize, counted in pendingStore.bytes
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
	now func() time.Time

	mu    sync.Mutex
	byID  map[string]*list.Element
	order *list.List // of *pendingEntry, oldest first; one TTL, so also by expiry
	bytes int        // sum of the entries' sizes
}

func newPendingStore(now func() time.Time) *pendingStore {
	return &pendingStore{now: now, byID: make(map[string]*list.Element), order: list.New()}
}

// add stores req and returns its ID, which the login page carries in its
// URL. Expired entries are dropped first, then the oldest until the new
// entry fits both caps.
func (p *pendingStore) add(req authRequest) string {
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
	defer p.mu.Unlock()
	for e := p.order.Front(); e != nil; e = p.order.Front() {
		pe := e.Value.(*pendingEntry)
		if len(p.byID) < MaxPending && p.bytes+size <= MaxPendingBytes && now.Before(pe.created.Add(PendingTTL)) {
			break
		}
		p.remove(e)
	}
	p.byID[id] = p.order.PushBack(&pendingEntry{id: id, req: req, created: now, size: size})
	p.bytes += size
	return id
}

// take removes the request with the given ID and returns it. It reports
// false for an unknown, used, evicted or expired ID.
func (p *pendingStore) take(id string) (authRequest, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e, ok := p.byID[id]
	if !ok {
		return authRequest{}, false
	}
	pe := p.remove(e)
	if !p.now().Before(pe.created.Add(PendingTTL)) {
		return authRequest{}, false
	}
	return pe.req, true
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
