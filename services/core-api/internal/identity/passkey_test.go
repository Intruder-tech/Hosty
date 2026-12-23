package identity

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

const (
	testRPID   = "hosty.test"
	testOrigin = "https://admin.hosty.test"
)

// Authenticator data flags (WebAuthn §6.1).
const (
	flagUP byte = 0x01
	flagUV byte = 0x04
	flagBE byte = 0x08
	flagBS byte = 0x10
	flagAT byte = 0x40
)

// softAuthenticator is a software ES256 passkey for tests. Its fields can
// be changed between ceremonies to produce invalid responses.
type softAuthenticator struct {
	t       *testing.T
	key     *ecdsa.PrivateKey
	credID  []byte
	handle  []byte // user handle learned at registration
	counter uint32
	flags   byte   // flags set on every response
	origin  string // origin written into clientDataJSON
	rpID    string // RP ID whose hash goes into authenticator data
	signKey *ecdsa.PrivateKey
}

func newSoftAuthenticator(t *testing.T) *softAuthenticator {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		t.Fatal(err)
	}
	return &softAuthenticator{t: t, key: key, signKey: key, credID: id, flags: flagUP | flagUV,
		origin: testOrigin, rpID: testRPID}
}

var b64u = base64.RawURLEncoding

func (a *softAuthenticator) coseKey() []byte {
	a.t.Helper()
	pub, err := a.key.PublicKey.ECDH()
	if err != nil {
		a.t.Fatal(err)
	}
	raw := pub.Bytes() // 0x04 || X || Y
	k, err := webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{
			KeyType:   int64(webauthncose.EllipticKey),
			Algorithm: int64(webauthncose.AlgES256),
		},
		Curve:  1, // P-256
		XCoord: raw[1:33],
		YCoord: raw[33:],
	})
	if err != nil {
		a.t.Fatal(err)
	}
	return k
}

func (a *softAuthenticator) authData(flags byte, attested []byte) []byte {
	h := sha256.Sum256([]byte(a.rpID))
	out := append(h[:], flags)
	out = binary.BigEndian.AppendUint32(out, a.counter)
	return append(out, attested...)
}

func (a *softAuthenticator) clientData(typ string, challenge protocol.URLEncodedBase64) []byte {
	b, _ := json.Marshal(map[string]any{
		"type": typ, "challenge": b64u.EncodeToString(challenge), "origin": a.origin, "crossOrigin": false,
	})
	return b
}

// register answers a registration ceremony (the server's options JSON).
func (a *softAuthenticator) register(options []byte) string {
	a.t.Helper()
	var cc protocol.CredentialCreation
	if err := json.Unmarshal(options, &cc); err != nil {
		a.t.Fatalf("creation options: %v", err)
	}
	h, err := b64u.DecodeString(strings.TrimRight(string(mustJSONString(a.t, cc.Response.User.ID)), "="))
	if err != nil {
		a.t.Fatalf("user handle: %v", err)
	}
	a.handle = h
	attested := make([]byte, 16) // zero AAGUID
	attested = binary.BigEndian.AppendUint16(attested, uint16(len(a.credID)))
	attested = append(append(attested, a.credID...), a.coseKey()...)
	att, err := webauthncbor.Marshal(map[string]any{
		"fmt": "none", "attStmt": map[string]any{}, "authData": a.authData(a.flags|flagAT, attested),
	})
	if err != nil {
		a.t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{
		"id": b64u.EncodeToString(a.credID), "rawId": b64u.EncodeToString(a.credID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64u.EncodeToString(a.clientData("webauthn.create", cc.Response.Challenge)),
			"attestationObject": b64u.EncodeToString(att),
			"transports":        []string{"internal"},
		},
		"clientExtensionResults": map[string]any{},
	})
	return string(b)
}

// mustJSONString re-encodes a decoded JSON value (the user id arrives as a
// base64url string) and returns it unquoted.
func mustJSONString(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		t.Fatalf("user id is not a string: %s", b)
	}
	return s
}

// assert answers an assertion ceremony, advancing the signature counter.
func (a *softAuthenticator) assert(options []byte) string {
	a.t.Helper()
	var ca protocol.CredentialAssertion
	if err := json.Unmarshal(options, &ca); err != nil {
		a.t.Fatalf("assertion options: %v", err)
	}
	a.counter++
	ad := a.authData(a.flags, nil)
	cd := a.clientData("webauthn.get", ca.Response.Challenge)
	cdh := sha256.Sum256(cd)
	digest := sha256.Sum256(append(append([]byte{}, ad...), cdh[:]...))
	sig, err := ecdsa.SignASN1(rand.Reader, a.signKey, digest[:])
	if err != nil {
		a.t.Fatal(err)
	}
	b, _ := json.Marshal(map[string]any{
		"id": b64u.EncodeToString(a.credID), "rawId": b64u.EncodeToString(a.credID), "type": "public-key",
		"response": map[string]any{
			"clientDataJSON":    b64u.EncodeToString(cd),
			"authenticatorData": b64u.EncodeToString(ad),
			"signature":         b64u.EncodeToString(sig),
			"userHandle":        b64u.EncodeToString(a.handle),
		},
		"clientExtensionResults": map[string]any{},
	})
	return string(b)
}

func TestNewWebAuthn(t *testing.T) {
	if wa, err := newWebAuthn("", nil); wa != nil || err != nil {
		t.Fatalf("empty RP ID must disable passkeys: %v %v", wa, err)
	}
	if _, err := newWebAuthn(testRPID, nil); err == nil {
		t.Fatal("an RP without origins must be rejected")
	}
	wa, err := newWebAuthn(testRPID, []string{testOrigin})
	if err != nil {
		t.Fatal(err)
	}
	if sel := wa.Config.AuthenticatorSelection; sel.UserVerification != protocol.VerificationRequired {
		t.Fatalf("user verification must be required: %+v", sel)
	}
}

func TestNormalizePasskeyName(t *testing.T) {
	if n, err := normalizePasskeyName("  YubiKey 5C  "); err != nil || n != "YubiKey 5C" {
		t.Fatalf("got %q %v", n, err)
	}
	for _, bad := range []string{"", "   ", strings.Repeat("x", 65), "a\x00b", "line\nbreak", "\xff"} {
		if _, err := normalizePasskeyName(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
	if _, err := normalizePasskeyName(strings.Repeat("é", 64)); err != nil {
		t.Errorf("64 runes rejected: %v", err)
	}
}

func TestTruncate(t *testing.T) {
	if got := truncate("short", 10); got != "short" {
		t.Fatal(got)
	}
	if got := truncate(strings.Repeat("a", 300), 256); len(got) != 256+len("…") {
		t.Fatalf("len %d", len(got))
	}
	if got := truncate("ééé", 3); got != "é…" { // never splits a rune
		t.Fatalf("%q", got)
	}
}

func TestValidUUID(t *testing.T) {
	for s, want := range map[string]bool{
		"0190b5d2-6a3e-7c4f-9a1b-2c3d4e5f6a7b": true,
		"0190B5D2-6A3E-7C4F-9A1B-2C3D4E5F6A7B": true,
		"0190b5d2-6a3e-7c4f-9a1b-2c3d4e5f6a7":  false,
		"0190b5d2x6a3e-7c4f-9a1b-2c3d4e5f6a7b": false,
		"0190b5d2-6a3e-7c4f-9a1b-2c3d4e5f6a7g": false,
		"' OR 1=1 --":                          false,
	} {
		if validUUID(s) != want {
			t.Errorf("validUUID(%q) != %v", s, want)
		}
	}
}

func TestClipUserAgent(t *testing.T) {
	long := strings.Repeat("a", maxUserAgent-1) + "é" + "tail" // é straddles the limit
	for name, tc := range map[string]struct{ in, want string }{
		"short":         {"Mozilla/5.0", "Mozilla/5.0"},
		"exact":         {strings.Repeat("a", maxUserAgent), strings.Repeat("a", maxUserAgent)},
		"rune boundary": {long, strings.Repeat("a", maxUserAgent-1)},
		"invalid utf8":  {"ab\xff\xfecd", "ab\uFFFDcd"},
	} {
		got := clipUserAgent(tc.in)
		if got != tc.want || !utf8.ValidString(got) || len(got) > maxUserAgent {
			t.Errorf("%s: %q", name, got)
		}
	}
}
