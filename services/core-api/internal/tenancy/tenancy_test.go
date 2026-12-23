package tenancy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"strconv"
	"strings"
	"testing"
)

func TestNamesFor(t *testing.T) {
	n, err := NamesFor("0194f5c2-7a1b-7c3d-9e8f-0123456789ab")
	if err != nil {
		t.Fatal(err)
	}
	want := Names{
		Database:   "t_0194f5c27a1b7c3d9e8f0123456789ab",
		Owner:      "t_0194f5c27a1b7c3d9e8f0123456789ab_owner",
		App:        "t_0194f5c27a1b7c3d9e8f0123456789ab_app",
		SecretPath: "tenants/0194f5c2-7a1b-7c3d-9e8f-0123456789ab/db",
	}
	if n != want {
		t.Fatalf("got %+v", n)
	}
	if len(n.Owner) > 63 {
		t.Fatal("role name exceeds PostgreSQL's identifier limit")
	}
	for _, bad := range []string{"", "0194F5C2-7A1B-7C3D-9E8F-0123456789AB", "0194f5c27a1b7c3d9e8f0123456789ab",
		"0194f5c2-7a1b-7c3d-9e8f-0123456789ab; drop", "../../x", "0194f5c2-7a1b-7c3d-9e8f-0123456789a\"", "x"} {
		if _, err := NamesFor(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestValidation(t *testing.T) {
	for _, s := range []string{"abc", "city-hospital", "a1b", strings.Repeat("a", 63)} {
		if !ValidSlug(s) {
			t.Errorf("slug %q rejected", s)
		}
	}
	for _, s := range []string{"", "ab", "-abc", "abc-", "ABC", "a_b", "a b", strings.Repeat("a", 64), "abc\n"} {
		if ValidSlug(s) {
			t.Errorf("slug %q accepted", s)
		}
	}
	if s, ok := CleanDisplayName("  City Hospital  "); !ok || s != "City Hospital" {
		t.Errorf("display name: %q %v", s, ok)
	}
	if s, ok := CleanDisplayName(strings.Repeat("é", 200)); !ok || s == "" {
		t.Error("200 characters must be accepted")
	}
	for _, s := range []string{"", "   ", strings.Repeat("a", 201), "a\x00b", "a\nb", "\xff"} {
		if _, ok := CleanDisplayName(s); ok {
			t.Errorf("display name %q accepted", s)
		}
	}
}

// TestSCRAMVerifierMatchesRFC7677 checks the verifier against the RFC 7677
// SCRAM-SHA-256 exchange (user "user", password "pencil"): the server key
// must reproduce the server signature, and the stored key must be the hash
// of the client key recovered from the client proof.
func TestSCRAMVerifierMatchesRFC7677(t *testing.T) {
	salt, _ := base64.StdEncoding.DecodeString("W22ZaJ0SNY7soEsUEjb6gQ==")
	v, err := scramVerifierWithSalt("pencil", salt, 4096)
	if err != nil {
		t.Fatal(err)
	}
	if !verifierPattern.MatchString(v) {
		t.Fatalf("verifier format: %s", v)
	}
	head, keys, _ := strings.Cut(strings.TrimPrefix(v, "SCRAM-SHA-256$"), "$")
	iter, gotSalt, _ := strings.Cut(head, ":")
	if n, _ := strconv.Atoi(iter); n != 4096 || gotSalt != "W22ZaJ0SNY7soEsUEjb6gQ==" {
		t.Fatalf("header: %s", head)
	}
	storedB64, serverB64, _ := strings.Cut(keys, ":")
	storedKey, _ := base64.StdEncoding.DecodeString(storedB64)
	serverKey, _ := base64.StdEncoding.DecodeString(serverB64)

	authMessage := "n=user,r=rOprNGfwEbeRWgbNEkqO," +
		"r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0,s=W22ZaJ0SNY7soEsUEjb6gQ==,i=4096," +
		"c=biws,r=rOprNGfwEbeRWgbNEkqO%hvYDpWUa2RaTCAfuxFIlj)hNlF$k0"
	mac := func(key []byte) []byte {
		m := hmac.New(sha256.New, key)
		m.Write([]byte(authMessage))
		return m.Sum(nil)
	}

	if got := base64.StdEncoding.EncodeToString(mac(serverKey)); got != "6rriTRBi23WpRR/wtup+mMhUZUn/dB5nLTJRsjl95G4=" {
		t.Fatalf("server signature %s", got)
	}
	proof, _ := base64.StdEncoding.DecodeString("dHzbZapWIk4jUhN+Ute9ytag9zjfMHgsqmmiz7AndVQ=")
	sig := mac(storedKey)
	clientKey := make([]byte, len(proof))
	for i := range proof {
		clientKey[i] = proof[i] ^ sig[i]
	}
	if h := sha256.Sum256(clientKey); !hmac.Equal(h[:], storedKey) {
		t.Fatal("stored key does not match the client proof")
	}

	a, _ := scramVerifier("pencil")
	b, _ := scramVerifier("pencil")
	if a == b || !verifierPattern.MatchString(a) {
		t.Fatal("verifiers must use a fresh salt")
	}
}

func TestDescribeRedactsAndTruncates(t *testing.T) {
	r := &run{step: stepAppRole, redact: []string{"s3cret-value"}}
	msg := r.describe(errors.New("boom s3cret-value " + strings.Repeat("é", 400)))
	if strings.Contains(msg, "s3cret-value") || !strings.HasPrefix(msg, "app_role: boom [redacted]") {
		t.Fatalf("not redacted: %.60s", msg)
	}
	if len(msg) > 500 || !strings.HasSuffix(msg, "é") {
		t.Fatalf("not truncated on a rune boundary: %d bytes", len(msg))
	}
}

func TestCleanReason(t *testing.T) {
	for in, ok := range map[string]bool{
		"":                        true,
		"unpaid invoice":          true,
		"überfällig – 30 Tage":    true,
		strings.Repeat("é", 500):  true,
		strings.Repeat("a", 501):  false,
		"line\nbreak":             false,
		"bell\a":                  false,
		"\x7f":                    false,
		"bad \xff utf-8":          false,
		"zero\u200bwidth is fine": true,
	} {
		if _, got := CleanReason(in); got != ok {
			t.Errorf("CleanReason(%q) = %v, want %v", in, got, ok)
		}
	}
}
