package authn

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

// softKey is a test-only software passkey: an ES256 key pair with
// attestation "none", enough to drive go-webauthn's registration and login
// verification without a browser. Fields are knobs that tests flip to make
// the authenticator misbehave.
type softKey struct {
	priv       *ecdsa.PrivateKey
	id         []byte
	userHandle []byte
	count      uint32
	// flags sent in authenticator data (attested credential data is added
	// on create). Default: user present + user verified.
	flags byte
	// origin, rpID and typ override what goes into client data and the RP
	// ID hash when set.
	origin string
	rpID   string
	typ    string
	// crossOrigin and topOrigin claim the call came from a cross-origin
	// iframe.
	crossOrigin bool
	topOrigin   string
}

const (
	flagUP = 0x01
	flagUV = 0x04
	flagBE = 0x08
	flagBS = 0x10
	flagAT = 0x40
)

func newSoftKey(t *testing.T, userHandle []byte) *softKey {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	rand.Read(id)
	return &softKey{priv: priv, id: id, userHandle: userHandle, flags: flagUP | flagUV}
}

// create answers navigator.credentials.create with options opts as a
// browser at origin would, returning the PublicKeyCredential JSON.
func (k *softKey) create(t *testing.T, opts *protocol.CredentialCreation, origin string) []byte {
	t.Helper()
	rpID := opts.Response.RelyingParty.ID
	clientData := k.clientData(t, "webauthn.create", opts.Response.Challenge, origin)

	pub, err := k.priv.PublicKey.Bytes() // 0x04 ‖ X ‖ Y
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
	authData := k.authData(rpID, flagAT)
	authData = append(authData, make([]byte, 16)...) // AAGUID: zero
	authData = binary.BigEndian.AppendUint16(authData, uint16(len(k.id)))
	authData = append(authData, k.id...)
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

// get answers navigator.credentials.get with options opts as a browser at
// origin would, returning the PublicKeyCredential JSON.
func (k *softKey) get(t *testing.T, opts *protocol.CredentialAssertion, origin string) []byte {
	t.Helper()
	clientData := k.clientData(t, "webauthn.get", opts.Response.Challenge, origin)
	authData := k.authData(opts.Response.RelyingPartyID, 0)
	cdHash := sha256.Sum256(clientData)
	digest := sha256.Sum256(append(authData, cdHash[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, k.priv, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	return k.marshal(t, map[string]any{
		"clientDataJSON":    b64(clientData),
		"authenticatorData": b64(authData),
		"signature":         b64(sig),
		"userHandle":        b64(k.userHandle),
	})
}

func (k *softKey) clientData(t *testing.T, typ string, challenge []byte, origin string) []byte {
	t.Helper()
	if k.typ != "" {
		typ = k.typ
	}
	if k.origin != "" {
		origin = k.origin
	}
	data := map[string]any{
		"type":        typ,
		"challenge":   b64(challenge),
		"origin":      origin,
		"crossOrigin": k.crossOrigin,
	}
	if k.topOrigin != "" {
		data["topOrigin"] = k.topOrigin
	}
	cd, err := json.Marshal(data)
	if err != nil {
		t.Fatal(err)
	}
	return cd
}

// authData is rpIdHash ‖ flags ‖ signCount; each call counts one use.
func (k *softKey) authData(rpID string, extra byte) []byte {
	if k.rpID != "" {
		rpID = k.rpID
	}
	h := sha256.Sum256([]byte(rpID))
	if k.count != 0 {
		k.count++
	}
	d := append(h[:], k.flags|extra)
	return binary.BigEndian.AppendUint32(d, k.count)
}

func (k *softKey) marshal(t *testing.T, response map[string]any) []byte {
	t.Helper()
	b, err := json.Marshal(map[string]any{
		"id":                      b64(k.id),
		"rawId":                   b64(k.id),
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
