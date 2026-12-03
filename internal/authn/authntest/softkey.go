// Package authntest is a software passkey for tests: an ES256 key pair with
// attestation "none" that answers navigator.credentials.create and .get the
// way a browser would, so go-webauthn's verification runs end to end
// without a browser. Only _test.go files import it; it is never linked into
// the iam binary.
package authntest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/go-webauthn/webauthn/protocol"
)

// SoftKey is a software passkey. Fields are knobs that tests flip to make
// the authenticator misbehave.
type SoftKey struct {
	Priv       *ecdsa.PrivateKey
	ID         []byte
	UserHandle []byte
	Count      uint32
	// flags sent in authenticator data (attested credential data is added
	// on create). Default: user present + user verified.
	Flags byte
	// origin, rpID and typ override what goes into client data and the RP
	// ID hash when set.
	Origin string
	RPID   string
	Typ    string
	// crossOrigin and topOrigin claim the call came from a cross-origin
	// iframe.
	CrossOrigin bool
	TopOrigin   string
}

const (
	FlagUP = 0x01
	FlagUV = 0x04
	FlagBE = 0x08
	FlagBS = 0x10
	FlagAT = 0x40
)

// New returns a passkey with a fresh key pair and a random 16-byte credential
// ID that answers with userHandle. It sends user present + user verified.
func New(t testing.TB, userHandle []byte) *SoftKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	rand.Read(id)
	return &SoftKey{Priv: priv, ID: id, UserHandle: userHandle, Flags: FlagUP | FlagUV}
}

// Create answers navigator.credentials.create with options opts as a
// browser at origin would, returning the PublicKeyCredential JSON.
func (k *SoftKey) Create(t testing.TB, opts *protocol.CredentialCreation, origin string) []byte {
	t.Helper()
	rpID := opts.Response.RelyingParty.ID
	clientData := k.clientData(t, "webauthn.create", opts.Response.Challenge, origin)

	pub, err := k.Priv.PublicKey.Bytes() // 0x04 ‖ X ‖ Y
	if err != nil {
		t.Fatal(err)
	}
	coseKey := cborMap(
		cborInt(1), cborInt(2), // kty: EC2
		cborInt(3), cborInt(-7), // alg: ES256
		cborInt(-1), cborInt(1), // crv: P-256
		cborInt(-2), cborBytes(pub[1:33]),
		cborInt(-3), cborBytes(pub[33:65]),
	)
	authData := k.authData(rpID, FlagAT)
	authData = append(authData, make([]byte, 16)...) // AAGUID: zero
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(k.ID)))
	authData = append(authData, k.ID...)
	authData = append(authData, coseKey...)
	attObj := cborMap(
		cborText("fmt"), cborText("none"),
		cborText("attStmt"), cborMap(),
		cborText("authData"), cborBytes(authData),
	)
	return k.marshal(t, map[string]any{
		"clientDataJSON":    b64(clientData),
		"attestationObject": b64(attObj),
		"transports":        []string{"internal"},
	})
}

// Get answers navigator.credentials.get with options opts as a browser at
// origin would, returning the PublicKeyCredential JSON.
func (k *SoftKey) Get(t testing.TB, opts *protocol.CredentialAssertion, origin string) []byte {
	t.Helper()
	clientData := k.clientData(t, "webauthn.get", opts.Response.Challenge, origin)
	authData := k.authData(opts.Response.RelyingPartyID, 0)
	cdHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(authData, cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.Priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return k.marshal(t, map[string]any{
		"clientDataJSON":    b64(clientData),
		"authenticatorData": b64(authData),
		"signature":         b64(sig),
		"userHandle":        b64(k.UserHandle),
	})
}

func (k *SoftKey) clientData(t testing.TB, typ string, challenge []byte, origin string) []byte {
	t.Helper()
	if k.Typ != "" {
		typ = k.Typ
	}
	if k.Origin != "" {
		origin = k.Origin
	}
	data := map[string]any{
		"type":        typ,
		"challenge":   b64(challenge),
		"origin":      origin,
		"crossOrigin": k.CrossOrigin,
	}
	if k.TopOrigin != "" {
		data["topOrigin"] = k.TopOrigin
	}
	cd, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return cd
}

// authData is rpIdHash ‖ flags ‖ signCount; each call counts one use.
func (k *SoftKey) authData(rpID string, extra byte) []byte {
	if k.RPID != "" {
		rpID = k.RPID
	}
	h := sha256.Sum256([]byte(rpID))
	if k.Count != 0 {
		k.Count++
	}
	d := append(h[:], k.Flags|extra)
	return binary.BigEndian.AppendUint32(d, k.Count)
}

func (k *SoftKey) marshal(t testing.TB, response map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"id":                      b64(k.ID),
		"rawId":                   b64(k.ID),
		"type":                    "public-key",
		"response":                response,
		"clientExtensionResults":  map[string]any{},
		"authenticatorAttachment": "platform",
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// Minimal CBOR encoder (RFC 8949): just the types WebAuthn needs.

func cborHead(major byte, n uint64) []byte {
	m := major << 5
	switch {
	case n < 24:
		return []byte{m | byte(n)}
	case n <= 0xff:
		return []byte{m | 24, byte(n)}
	case n <= 0xffff:
		return binary.BigEndian.AppendUint16([]byte{m | 25}, uint16(n))
	default:
		return binary.BigEndian.AppendUint32([]byte{m | 26}, uint32(n))
	}
}

func cborInt(v int64) []byte {
	if v >= 0 {
		return cborHead(0, uint64(v))
	}
	return cborHead(1, uint64(-1-v))
}

func cborBytes(b []byte) []byte { return append(cborHead(2, uint64(len(b))), b...) }

func cborText(s string) []byte { return append(cborHead(3, uint64(len(s))), s...) }

// cborMap takes alternating encoded keys and values.
func cborMap(kv ...[]byte) []byte {
	out := cborHead(5, uint64(len(kv)/2))
	for _, b := range kv {
		out = append(out, b...)
	}
	return out
}
