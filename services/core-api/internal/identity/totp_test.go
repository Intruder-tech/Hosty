package identity

import (
	"bytes"
	"net/url"
	"strings"
	"testing"
	"time"
)

var rfcSecret = []byte("12345678901234567890")

// RFC 4226 Appendix D.
func TestHOTPVectors(t *testing.T) {
	want := []string{"755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583", "399871", "520489"}
	for i, w := range want {
		if got := hotp(rfcSecret, uint64(i), 6); got != w {
			t.Errorf("counter %d: got %s want %s", i, got, w)
		}
	}
}

// RFC 6238 Appendix B (SHA-1, 8 digits).
func TestTOTPVectors(t *testing.T) {
	for unix, w := range map[int64]string{
		59: "94287082", 1111111109: "07081804", 1111111111: "14050471",
		1234567890: "89005924", 2000000000: "69279037", 20000000000: "65353130",
	} {
		if got := hotp(rfcSecret, uint64(totpStep(time.Unix(unix, 0))), 8); got != w {
			t.Errorf("t=%d: got %s want %s", unix, got, w)
		}
	}
}

func TestMatchTOTPWindow(t *testing.T) {
	now := time.Unix(1_700_000_000, 0)
	cur := totpStep(now)
	for d := int64(-1); d <= 1; d++ {
		step, ok := matchTOTP(rfcSecret, hotp(rfcSecret, uint64(cur+d), 6), now)
		if !ok || step != cur+d {
			t.Errorf("skew %d: ok=%v step=%d", d, ok, step)
		}
	}
	for _, d := range []int64{-2, 2} {
		if _, ok := matchTOTP(rfcSecret, hotp(rfcSecret, uint64(cur+d), 6), now); ok {
			t.Errorf("skew %d accepted", d)
		}
	}
	code := hotp(rfcSecret, uint64(cur), 6)
	if _, ok := matchTOTP(rfcSecret, code[:3]+" "+code[3:], now); !ok {
		t.Error("code with a space rejected")
	}
	for _, bad := range []string{"", "12345", "1234567", "12345a", "١٢٣٤٥٦", strings.Repeat("9", 100)} {
		if _, ok := matchTOTP(rfcSecret, bad, now); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestOTPAuthURI(t *testing.T) {
	u, err := url.Parse(otpauthURI("ops+x@hosty.example", rfcSecret))
	if err != nil {
		t.Fatal(err)
	}
	if u.Scheme != "otpauth" || u.Host != "totp" || u.Path != "/Hosty:ops+x@hosty.example" {
		t.Fatalf("label: %s %s %s", u.Scheme, u.Host, u.Path)
	}
	q := u.Query()
	if q.Get("secret") != b32.EncodeToString(rfcSecret) || q.Get("issuer") != "Hosty" ||
		q.Get("digits") != "6" || q.Get("period") != "30" || q.Get("algorithm") != "SHA1" {
		t.Fatalf("query: %v", q)
	}
}

func TestRecoveryCodes(t *testing.T) {
	codes, err := newRecoveryCodes()
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, c := range codes {
		if len(c) != 19 || strings.Count(c, "-") != 3 || c != strings.ToLower(c) {
			t.Fatalf("format: %q", c)
		}
		n, ok := normalizeRecoveryCode(c)
		if !ok || seen[n] {
			t.Fatalf("normalize %q: %q %v", c, n, ok)
		}
		seen[n] = true
		if n2, _ := normalizeRecoveryCode(" " + strings.ToUpper(strings.ReplaceAll(c, "-", " ")) + " "); n2 != n {
			t.Fatalf("variant of %q normalized to %q", c, n2)
		}
	}
	if len(codes) != recoveryCodeCount {
		t.Fatalf("got %d codes", len(codes))
	}
	for _, bad := range []string{"", "abcd-efgh", "abcd-efgh-ijkl-mno1", "abcd-efgh-ijkl-mnopq", "abcd-efgh-ijkl-mn0p"} {
		if _, ok := normalizeRecoveryCode(bad); ok {
			t.Errorf("%q accepted", bad)
		}
	}
}

func testKey(b byte) []byte { return bytes.Repeat([]byte{b}, MFAKeyLen) }

func TestSealOpen(t *testing.T) {
	k, err := newMFAKeys(testKey(1))
	if err != nil {
		t.Fatal(err)
	}
	blob, err := k.seal("admin-a", rfcSecret)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(blob, rfcSecret) || len(blob) != 1+12+len(rfcSecret)+16 {
		t.Fatalf("blob must hide the secret and be version|nonce|ct|tag, len %d", len(blob))
	}
	if pt, err := k.open("admin-a", blob); err != nil || !bytes.Equal(pt, rfcSecret) {
		t.Fatalf("round trip: %v", err)
	}
	if blob2, _ := k.seal("admin-a", rfcSecret); bytes.Equal(blob, blob2) {
		t.Fatal("nonce reused")
	}

	other, _ := newMFAKeys(testKey(2))
	tampered := bytes.Clone(blob)
	tampered[len(tampered)-1] ^= 1
	badVersion := bytes.Clone(blob)
	badVersion[0] = 9
	for name, f := range map[string]func() error{
		"other admin": func() error { _, err := k.open("admin-b", blob); return err },
		"other key":   func() error { _, err := other.open("admin-a", blob); return err },
		"tampered":    func() error { _, err := k.open("admin-a", tampered); return err },
		"version":     func() error { _, err := k.open("admin-a", badVersion); return err },
		"short":       func() error { _, err := k.open("admin-a", blob[:20]); return err },
	} {
		if f() == nil {
			t.Errorf("%s: open succeeded", name)
		}
	}

	if _, err := newMFAKeys(testKey(1)[:31]); err == nil {
		t.Error("short master key accepted")
	}
}

func TestRecoveryHashIsKeyedAndBound(t *testing.T) {
	k1, _ := newMFAKeys(testKey(1))
	k2, _ := newMFAKeys(testKey(2))
	h := k1.recoveryHash("admin-a", "ABCDEFGHIJKLMNOP")
	if len(h) != 32 {
		t.Fatalf("len %d", len(h))
	}
	for name, o := range map[string][]byte{
		"other key":   k2.recoveryHash("admin-a", "ABCDEFGHIJKLMNOP"),
		"other admin": k1.recoveryHash("admin-b", "ABCDEFGHIJKLMNOP"),
		"other code":  k1.recoveryHash("admin-a", "ABCDEFGHIJKLMNOQ"),
	} {
		if bytes.Equal(h, o) {
			t.Errorf("%s: same hash", name)
		}
	}
}
