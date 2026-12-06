package authn

import (
	"bytes"
	"container/list"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// CeremonyTTL is how long a WebAuthn challenge stays usable (PRD §5.2, §7):
// a constant, not a setting. It is also the timeout hint sent to the
// browser.
const CeremonyTTL = 5 * time.Minute

// MaxCeremonies caps the in-memory challenge store (PRD §6: no rate
// limiting, so floods must not exhaust memory). When it is full, starting a
// ceremony evicts the oldest one. An entry is well under 1 KB, so the cap
// bounds the store to a few MB.
const MaxCeremonies = 10_000

// busyFor is how long after the store last had to drop a live challenge
// to make room a missing one is reported as ErrCeremonyDropped, and the
// least time between two log lines about dropped challenges. Each browser
// holds at most one challenge, so with iam's few thousand users the store
// fills only when a client that keeps no cookies floods it (owner request
// of 6 December 2026: tell people while that happens).
const busyFor = time.Minute

// CeremonyCookieName binds a ceremony to the browser that started it (PRD
// §5.2), so a challenge an attacker obtains can't be completed in a
// victim's browser, or the reverse. The __Host- prefix makes browsers
// refuse it unless it is Secure, has Path=/ and no Domain.
const CeremonyCookieName = "__Host-iam_ceremony"

// ceremonyIDSize is the number of random bytes in a ceremony cookie value
// (iam-conventions: bearer secrets are 32 random bytes, base64url).
const ceremonyIDSize = 32

var (
	// ErrNoCeremony: the request has no ceremony cookie, or its ceremony is
	// unknown, already used, expired, evicted or of the other kind. The
	// browser has to start again.
	ErrNoCeremony = errors.New("authn: no passkey ceremony in progress, or it has expired")
	// ErrCeremonyDropped is ErrNoCeremony (errors.Is holds for both) for
	// a ceremony that is unknown while the store has dropped live ones to
	// make room within busyFor: most likely a flood pushed it out, so
	// trying again at once may work. It never comes with a usable
	// ceremony.
	ErrCeremonyDropped = fmt.Errorf("%w: dropped while the store was full", ErrNoCeremony)
	// ErrCeremonyFailed wraps every rejection of the authenticator's
	// response (bad signature, wrong origin or RP ID, no user verification,
	// unknown credential, ...).
	ErrCeremonyFailed = errors.New("authn: the passkey response was rejected")
	// ErrPasskeyRefused: the login assertion proved possession of a
	// registered passkey for this ceremony (user handle, challenge, origin,
	// RP ID, user presence and verification, and the signature over them
	// all verified against the stored public key), but go-webauthn refused
	// it afterwards, e.g. because the backup eligibility flag changed.
	// Unlike ErrCeremonyFailed, such a failure may be audited (PRD §5.8).
	ErrPasskeyRefused = errors.New("authn: the passkey verified but was refused")
)

type ceremonyKind int

const (
	kindRegistration ceremonyKind = iota + 1
	kindLogin
)

type ceremony struct {
	key     [sha256.Size]byte // SHA-256 of the cookie value
	kind    ceremonyKind
	session webauthn.SessionData
	expires time.Time
}

// Ceremonies runs WebAuthn registration and login ceremonies with
// go-webauthn and keeps their challenges in memory (PRD §7): single-use,
// valid for CeremonyTTL, bound to the browser by a ceremony cookie and
// capped at MaxCeremonies, oldest first. It is safe for concurrent use.
type Ceremonies struct {
	wa  *webauthn.WebAuthn
	now func() time.Time

	logger *slog.Logger

	mu    sync.Mutex
	byKey map[[sha256.Size]byte]*list.Element
	order *list.List // of *ceremony, oldest first; all share one TTL, so also by expiry
	// Live ceremonies dropped to make room: how many since the last log
	// line, when the last one was, and when that line was written.
	dropped    int
	lastDrop   time.Time
	lastLogged time.Time
}

// NewCeremonies configures WebAuthn for the issuer (PRD §5.2, §8): the RP ID
// is the issuer's host and the only accepted origin is the issuer itself;
// user verification and discoverable credentials are required and
// attestation is "none". issuer must already be validated (config).
// logger gets a warning, at most once per busyFor, while live ceremonies
// are dropped to make room.
func NewCeremonies(issuer string, now func() time.Time, logger *slog.Logger) (*Ceremonies, error) {
	u, err := url.Parse(issuer)
	if err != nil {
		return nil, fmt.Errorf("authn: issuer: %w", err)
	}
	rpID := u.Hostname()
	required := true
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          rpID,
		RPDisplayName: rpID,
		RPOrigins:     []string{u.Scheme + "://" + u.Host},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			RequireResidentKey: &required,
			ResidentKey:        protocol.ResidentKeyRequirementRequired,
			UserVerification:   protocol.VerificationRequired,
		},
		AttestationPreference: protocol.PreferNoAttestation,
		// The browser's timeout hint. Expiry itself is enforced here with
		// the injected clock, so the library's own check stays off.
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Timeout: CeremonyTTL, TimeoutUVD: CeremonyTTL},
			Registration: webauthn.TimeoutConfig{Timeout: CeremonyTTL, TimeoutUVD: CeremonyTTL},
		},
	})
	if err != nil {
		return nil, fmt.Errorf("authn: webauthn config: %w", err)
	}
	return &Ceremonies{
		wa:     wa,
		now:    now,
		logger: logger,
		byKey:  make(map[[sha256.Size]byte]*list.Element),
		order:  list.New(),
	}, nil
}

// BeginRegistration starts a registration ceremony for user, sets the
// ceremony cookie on w and returns the options for
// navigator.credentials.create. Every credential user.WebAuthnCredentials
// returns is sent as excludeCredentials (PRD §5.2), so pass a user without
// credentials when they are about to be replaced (enrollment, re-enroll).
// A ceremony the browser had already started is dropped.
func (c *Ceremonies) BeginRegistration(w http.ResponseWriter, r *http.Request, user webauthn.User) (*protocol.CredentialCreation, error) {
	var exclude []protocol.CredentialDescriptor
	for _, cred := range user.WebAuthnCredentials() {
		exclude = append(exclude, cred.Descriptor())
	}
	creation, session, err := c.wa.BeginRegistration(user, webauthn.WithExclusions(exclude))
	if err != nil {
		return nil, fmt.Errorf("authn: begin registration: %w", err)
	}
	c.start(w, r, kindRegistration, *session)
	return creation, nil
}

// FinishRegistration completes the registration ceremony bound to r's
// ceremony cookie with the browser's PublicKeyCredential (JSON) and
// returns the verified credential for user, who must be the user the
// ceremony was started for. The ceremony is used up whatever the outcome,
// and the cookie is cleared. Errors: ErrNoCeremony (or ErrCeremonyDropped,
// which is one), ErrCeremonyFailed.
func (c *Ceremonies) FinishRegistration(w http.ResponseWriter, r *http.Request, user webauthn.User, response []byte) (*webauthn.Credential, error) {
	session, err := c.take(w, r, kindRegistration)
	if err != nil {
		return nil, err
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCeremonyFailed, err)
	}
	cred, err := c.wa.CreateCredential(user, session, parsed)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrCeremonyFailed, err)
	}
	return cred, nil
}

// BeginLogin starts a usernameless login ceremony (discoverable
// credentials, empty allowCredentials), sets the ceremony cookie on w and
// returns the options for navigator.credentials.get. A ceremony the
// browser had already started is dropped.
func (c *Ceremonies) BeginLogin(w http.ResponseWriter, r *http.Request) (*protocol.CredentialAssertion, error) {
	assertion, session, err := c.wa.BeginDiscoverableLogin()
	if err != nil {
		return nil, fmt.Errorf("authn: begin login: %w", err)
	}
	c.start(w, r, kindLogin, *session)
	return assertion, nil
}

// FinishLogin completes the login ceremony bound to r's ceremony cookie
// with the browser's PublicKeyCredential (JSON). lookup finds the user who
// owns the credential from its ID and user handle. It returns that user
// and the credential with its updated sign counter and flags. A non-zero
// counter below the stored one sets Authenticator.CloneWarning and still
// succeeds: the caller logs it (PRD §5.2: logged, not blocked). A counter
// of 0 never warns. The ceremony is used up whatever the outcome, and the
// cookie is cleared.
//
// Errors: ErrNoCeremony (or ErrCeremonyDropped, which is one);
// ErrCeremonyFailed when nothing proved the request
// came from the passkey's owner (go-webauthn looks the user up before it
// checks the challenge and signature, so a found user proves nothing);
// ErrPasskeyRefused, returned with the user, when the assertion verified
// but was refused afterwards.
func (c *Ceremonies) FinishLogin(w http.ResponseWriter, r *http.Request, response []byte, lookup webauthn.DiscoverableUserHandler) (webauthn.User, *webauthn.Credential, error) {
	session, err := c.take(w, r, kindLogin)
	if err != nil {
		return nil, nil, err
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %w", ErrCeremonyFailed, err)
	}
	var found webauthn.User
	user, cred, err := c.wa.ValidatePasskeyLogin(func(rawID, userHandle []byte) (webauthn.User, error) {
		u, err := lookup(rawID, userHandle)
		if err == nil {
			found = u
		}
		return u, err
	}, session, parsed)
	if err != nil {
		if found != nil && c.verified(found, session, parsed) {
			return found, nil, fmt.Errorf("%w: %w", ErrPasskeyRefused, err)
		}
		return nil, nil, fmt.Errorf("%w: %w", ErrCeremonyFailed, err)
	}
	// A counter of 0 is ignored (PRD §5.2: synced passkeys don't count).
	// go-webauthn flags 0 after a non-zero stored count as a decrease; it
	// isn't one. The stored count stays as it was.
	if parsed.Response.AuthenticatorData.Counter == 0 {
		cred.Authenticator.CloneWarning = false
	}
	return user, cred, nil
}

// verified reports whether the assertion p, which go-webauthn refused,
// still proves possession of one of user's passkeys for this ceremony: the
// user handle names user, and the client data, authenticator data and
// signature pass the same checks, with the same arguments, that
// go-webauthn's validateLogin makes before its later checks (backup flags,
// extension outputs, sign counter). It skips validateLogin's
// allowCredentials and metadata checks: discoverable logins have no
// allowCredentials, and NewCeremonies configures no metadata service.
func (c *Ceremonies) verified(user webauthn.User, session webauthn.SessionData, p *protocol.ParsedCredentialAssertionData) bool {
	if !bytes.Equal(p.Response.UserHandle, user.WebAuthnID()) {
		return false
	}
	for _, cred := range user.WebAuthnCredentials() {
		if !bytes.Equal(cred.ID, p.RawID) {
			continue
		}
		appID, err := p.GetAppID(session.Extensions, cred.AttestationFormat)
		if err != nil {
			return false
		}
		cfg := c.wa.Config
		return p.Verify(session.Challenge, session.GetRelyingPartyID(cfg.RPID), appID,
			session.GetOrigins(cfg.RPOrigins), cfg.RPOpaqueOrigins, cfg.RPTopOrigins,
			cfg.RPTopOriginVerificationMode, cfg.RPAllowCrossOrigin,
			session.UserVerification == protocol.VerificationRequired, true,
			cred.PublicKey, cfg.Signature) == nil
	}
	return false
}

// start stores a new ceremony under a fresh cookie value and sets the
// cookie. It first drops the browser's previous ceremony, expired ones and,
// when the store is full, the oldest, which is still live: that is
// recorded for take and logged at most once per busyFor, with how many
// were dropped since the last line and how long the last one had lasted.
func (c *Ceremonies) start(w http.ResponseWriter, r *http.Request, kind ceremonyKind, session webauthn.SessionData) {
	raw := make([]byte, ceremonyIDSize)
	rand.Read(raw) // crypto/rand.Read never fails (Go ≥ 1.24)
	now := c.now()
	e := &ceremony{key: sha256.Sum256(raw), kind: kind, session: session, expires: now.Add(CeremonyTTL)}

	c.mu.Lock()
	if old, ok := cookieKey(r); ok {
		c.removeLocked(old)
	}
	for front := c.order.Front(); front != nil && expired(front.Value.(*ceremony), now); front = c.order.Front() {
		c.removeLocked(front.Value.(*ceremony).key)
	}
	var lasted time.Duration
	droppedNow := false
	for c.order.Len() >= MaxCeremonies {
		old := c.removeLocked(c.order.Front().Value.(*ceremony).key)
		lasted = now.Sub(old.expires.Add(-CeremonyTTL))
		droppedNow = true
		c.dropped++
		c.lastDrop = now
	}
	dropped := 0
	if droppedNow && (c.lastLogged.IsZero() || now.Sub(c.lastLogged) >= busyFor) {
		dropped, c.dropped, c.lastLogged = c.dropped, 0, now
	}
	c.byKey[e.key] = c.order.PushBack(e)
	c.mu.Unlock()
	if dropped > 0 {
		c.logger.Warn("passkey challenges dropped: the store is full, most likely a flood of ceremony starts",
			"dropped", dropped, "lasted", lasted.Round(100*time.Millisecond).String())
	}

	http.SetCookie(w, &http.Cookie{
		Name:     CeremonyCookieName,
		Value:    base64.RawURLEncoding.EncodeToString(raw),
		Path:     "/",
		MaxAge:   int(CeremonyTTL / time.Second),
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
}

// take removes and returns the live ceremony of the given kind that r's
// cookie names, and clears the cookie. A ceremony of the other kind is
// removed too: every challenge is single-use. An unknown one is
// ErrCeremonyDropped when the store dropped live ceremonies within
// busyFor, and ErrNoCeremony otherwise.
func (c *Ceremonies) take(w http.ResponseWriter, r *http.Request, kind ceremonyKind) (webauthn.SessionData, error) {
	key, ok := cookieKey(r)
	if !ok {
		return webauthn.SessionData{}, ErrNoCeremony
	}
	http.SetCookie(w, &http.Cookie{
		Name:     CeremonyCookieName,
		Path:     "/",
		MaxAge:   -1,
		Secure:   true,
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
	})
	now := c.now()
	c.mu.Lock()
	e := c.removeLocked(key)
	busy := !c.lastDrop.IsZero() && now.Sub(c.lastDrop) < busyFor
	c.mu.Unlock()
	if e == nil && busy {
		return webauthn.SessionData{}, ErrCeremonyDropped
	}
	if e == nil || e.kind != kind || expired(e, now) {
		return webauthn.SessionData{}, ErrNoCeremony
	}
	return e.session, nil
}

// removeLocked deletes the ceremony with the key, if any, and returns it.
// c.mu must be held.
func (c *Ceremonies) removeLocked(key [sha256.Size]byte) *ceremony {
	el, ok := c.byKey[key]
	if !ok {
		return nil
	}
	delete(c.byKey, key)
	return c.order.Remove(el).(*ceremony)
}

// len is the number of stored ceremonies (tests).
func (c *Ceremonies) len() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.order.Len()
}

// expired reports whether e is dead at now: exactly CeremonyTTL after it
// started, it is.
func expired(e *ceremony, now time.Time) bool {
	return !now.Before(e.expires)
}

// cookieKey returns the store key for r's ceremony cookie. Only the
// canonical encoding of exactly ceremonyIDSize bytes is accepted.
func cookieKey(r *http.Request) ([sha256.Size]byte, bool) {
	c, err := r.Cookie(CeremonyCookieName)
	if err != nil {
		return [sha256.Size]byte{}, false
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(c.Value)
	if err != nil || len(raw) != ceremonyIDSize {
		return [sha256.Size]byte{}, false
	}
	return sha256.Sum256(raw), true
}
