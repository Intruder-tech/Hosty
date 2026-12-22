package identity

import (
	"context"
	"strings"
	"testing"
	"time"
)

// testParams keep tests fast while staying inside decode's accepted range.
var testParams = Argon2Params{MemoryKiB: 8 * 1024, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}

func TestHashVerifyRoundTrip(t *testing.T) {
	h := NewHasher(testParams, 2)
	ctx := context.Background()
	enc, err := h.Hash(ctx, "correct horse battery staple")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(enc, "$argon2id$v=19$m=8192,t=1,p=1$") {
		t.Fatalf("unexpected PHC string %q", enc)
	}
	if ok, err := h.Verify(ctx, enc, "correct horse battery staple"); err != nil || !ok {
		t.Fatalf("verify correct: ok=%v err=%v", ok, err)
	}
	if ok, err := h.Verify(ctx, enc, "correct horse battery stapl3"); err != nil || ok {
		t.Fatalf("verify wrong: ok=%v err=%v", ok, err)
	}
	enc2, _ := h.Hash(ctx, "correct horse battery staple")
	if enc == enc2 {
		t.Fatal("two hashes of the same password must differ (random salt)")
	}
	if h.NeedsRehash(enc) {
		t.Fatal("hash with current params must not need rehash")
	}
	if !NewHasher(DefaultArgon2Params, 1).NeedsRehash(enc) {
		t.Fatal("hash with weaker params must need rehash")
	}
}

func TestVerifyRejectsMalformedAndHostileHashes(t *testing.T) {
	h := NewHasher(testParams, 1)
	salt, key := "c2FsdHNhbHRzYWx0c2FsdA", "a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2V5a2U"
	for name, enc := range map[string]string{
		"empty":         "",
		"bcrypt":        "$2a$10$abcdefghijklmnopqrstuv",
		"argon2i":       "$argon2i$v=19$m=8192,t=1,p=1$" + salt + "$" + key,
		"old version":   "$argon2id$v=16$m=8192,t=1,p=1$" + salt + "$" + key,
		"huge memory":   "$argon2id$v=19$m=4194304,t=1,p=1$" + salt + "$" + key,
		"huge time":     "$argon2id$v=19$m=8192,t=1000,p=1$" + salt + "$" + key,
		"zero threads":  "$argon2id$v=19$m=8192,t=1,p=0$" + salt + "$" + key,
		"short salt":    "$argon2id$v=19$m=8192,t=1,p=1$c2FsdA$" + key,
		"bad base64":    "$argon2id$v=19$m=8192,t=1,p=1$!!!$" + key,
		"missing field": "$argon2id$v=19$m=8192,t=1,p=1$" + salt,
	} {
		if ok, err := h.Verify(context.Background(), enc, "whatever-password"); err == nil || ok {
			t.Errorf("%s: want error, got ok=%v err=%v", name, ok, err)
		}
	}
}

func TestPasswordPolicy(t *testing.T) {
	for pw, want := range map[string]bool{
		strings.Repeat("a", 14):                 false,
		strings.Repeat("a", 15):                 true,
		strings.Repeat("é", 15):                 true, // 15 characters, 30 bytes
		strings.Repeat("a", MaxPasswordLen):     true,
		strings.Repeat("a", MaxPasswordLen+1):   false,
		strings.Repeat("é", MaxPasswordLen/2+1): false, // too many bytes
	} {
		if got := CheckPolicy(pw) == nil; got != want {
			t.Errorf("CheckPolicy(len=%d bytes) ok=%v, want %v", len(pw), got, want)
		}
	}
}

func TestHasherBoundsConcurrency(t *testing.T) {
	h := NewHasher(testParams, 1)
	h.sem <- struct{}{} // occupy the only slot
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, err := h.Hash(ctx, "some-long-password"); err == nil {
		t.Fatal("hash must wait for a slot and fail when the context ends")
	}
	<-h.sem
}

func TestTokens(t *testing.T) {
	a, ha, err := newToken()
	if err != nil {
		t.Fatal(err)
	}
	b, _, _ := newToken()
	if a == b || len(a) != 43 || len(ha) != 32 {
		t.Fatalf("bad tokens %q %q (hash %d bytes)", a, b, len(ha))
	}
	if !validTokenShape(a) || validTokenShape(a[:42]) || validTokenShape(a[:42]+"!") || validTokenShape("") {
		t.Fatal("token shape check wrong")
	}
	if string(hashToken(a)) != string(ha) {
		t.Fatal("hashToken must match newToken digest")
	}
}

func TestValidEmail(t *testing.T) {
	for e, want := range map[string]bool{
		"a@b": true, "ops@hosty.example": true,
		"": false, "@b.c": false, "a@": false, "a@@b": false, "a b@c": false, "a@b\n": false,
	} {
		if got := validEmail(e); got != want {
			t.Errorf("validEmail(%q)=%v, want %v", e, got, want)
		}
	}
}
