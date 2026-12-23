package audit

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

func sampleEntry() Entry {
	return Entry{
		Seq: 7, OccurredAt: time.Date(2026, 12, 23, 10, 0, 0, 123456000, time.UTC),
		ActorType: ActorPlatformAdmin, ActorID: "a1", Action: "identity.mfa.verified", Outcome: Success,
		TargetType: "platform_admin", TargetID: "a1", RequestID: "r1", IP: "10.0.0.1",
		PrevHash: bytes.Repeat([]byte{1}, 32),
	}
}

func TestHashIsDeterministic(t *testing.T) {
	e := sampleEntry()
	if !bytes.Equal(computeHash(&e, []byte("{}")), computeHash(&e, []byte("{}"))) {
		t.Fatal("hash not deterministic")
	}
	if got := len(computeHash(&e, []byte("{}"))); got != 32 {
		t.Fatalf("hash length %d", got)
	}
}

// Every hashed field must change the hash.
func TestHashCoversEveryField(t *testing.T) {
	base := sampleEntry()
	baseHash := computeHash(&base, []byte("{}"))
	mutations := map[string]func(*Entry){
		"seq":         func(e *Entry) { e.Seq++ },
		"occurred_at": func(e *Entry) { e.OccurredAt = e.OccurredAt.Add(time.Microsecond) },
		"actor_type":  func(e *Entry) { e.ActorType = ActorSystem },
		"actor_id":    func(e *Entry) { e.ActorID += "x" },
		"action":      func(e *Entry) { e.Action += "x" },
		"outcome":     func(e *Entry) { e.Outcome = Failure },
		"target_type": func(e *Entry) { e.TargetType += "x" },
		"target_id":   func(e *Entry) { e.TargetID += "x" },
		"request_id":  func(e *Entry) { e.RequestID += "x" },
		"ip":          func(e *Entry) { e.IP = "10.0.0.2" },
		"prev_hash":   func(e *Entry) { e.PrevHash = bytes.Repeat([]byte{2}, 32) },
	}
	for name, mutate := range mutations {
		e := sampleEntry()
		mutate(&e)
		if bytes.Equal(computeHash(&e, []byte("{}")), baseHash) {
			t.Errorf("changing %s does not change the hash", name)
		}
	}
	if bytes.Equal(computeHash(&base, []byte(`{"k":"v"}`)), baseHash) {
		t.Error("changing details does not change the hash")
	}
	if bytes.Equal(computeHash(&base, []byte(`{ }`)), baseHash) {
		t.Error("reformatting details does not change the hash")
	}
}

// Length prefixes keep field boundaries: moving a character from one field
// to the next must change the hash.
func TestHashFieldBoundaries(t *testing.T) {
	a, b := sampleEntry(), sampleEntry()
	a.ActorID, a.Action = "a1i", "dentity.mfa.verified"
	b.ActorID, b.Action = "a1", "identity.mfa.verified"
	if bytes.Equal(computeHash(&a, []byte("{}")), computeHash(&b, []byte("{}"))) {
		t.Fatal("field boundary not encoded")
	}
}

func TestValidate(t *testing.T) {
	cases := map[string]func(*Entry){
		"actor type":       func(e *Entry) { e.ActorType = "root" },
		"outcome":          func(e *Entry) { e.Outcome = "ok" },
		"action shape":     func(e *Entry) { e.Action = "Login" },
		"action one part":  func(e *Entry) { e.Action = "login" },
		"action injection": func(e *Entry) { e.Action = "identity.login\nfake" },
		"ip":               func(e *Entry) { e.IP = "not-an-ip" },
		"actor id length":  func(e *Entry) { e.ActorID = strings.Repeat("x", 129) },
		"target type":      func(e *Entry) { e.TargetType = strings.Repeat("x", 65) },
		"request id":       func(e *Entry) { e.RequestID = strings.Repeat("x", 65) },
		"utf8":             func(e *Entry) { e.TargetID = "\xff" },
	}
	for name, mutate := range cases {
		e := sampleEntry()
		mutate(&e)
		if err := e.validate(Platform.actors); err == nil {
			t.Errorf("%s: invalid entry accepted", name)
		}
	}
	e := sampleEntry()
	if err := e.validate(Platform.actors); err != nil {
		t.Fatalf("valid entry rejected: %v", err)
	}
	e.IP = ""
	if err := e.validate(Platform.actors); err != nil {
		t.Fatalf("empty ip rejected: %v", err)
	}
}

func TestCanonicalDetails(t *testing.T) {
	got, err := canonicalDetails(map[string]string{"b": "2", "a": "<1>"})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"a":"\u003c1\u003e","b":"2"}`; string(got) != want {
		t.Fatalf("got %s, want %s", got, want)
	}
	if got, _ := canonicalDetails(nil); string(got) != "{}" {
		t.Fatalf("empty details = %s", got)
	}
	if _, err := canonicalDetails(map[string]string{"k": strings.Repeat("x", maxDetails)}); err == nil {
		t.Fatal("oversized details accepted")
	}
}

func TestParseAnchor(t *testing.T) {
	h := strings.Repeat("ab", 32)
	a, err := ParseAnchor("12:" + h)
	if err != nil || a.Seq != 12 || len(a.Hash) != 32 {
		t.Fatalf("ParseAnchor = %+v, %v", a, err)
	}
	for _, bad := range []string{"", "12", "x:" + h, "-1:" + h, "12:abcd", "12:" + strings.Repeat("zz", 32)} {
		if _, err := ParseAnchor(bad); err == nil {
			t.Errorf("ParseAnchor(%q) accepted", bad)
		}
	}
}

func TestTenantGenesisBindsTheOrganization(t *testing.T) {
	a := "01a2a38d-0000-7000-8000-00000000000a"
	if !bytes.Equal(TenantGenesis(a), TenantGenesis(strings.ToUpper(a))) {
		t.Fatal("genesis must not depend on the id's letter case")
	}
	if bytes.Equal(TenantGenesis(a), TenantGenesis("01a2a38d-0000-7000-8000-00000000000b")) {
		t.Fatal("two organizations share a genesis")
	}
	if bytes.Equal(TenantGenesis(a), Platform.Genesis()) || !bytes.Equal(Platform.Genesis(), make([]byte, 32)) {
		t.Fatal("platform genesis must be the zero hash, distinct from tenant ones")
	}
	// Genesis returns a copy.
	g := TenantChain(a).Genesis()
	g[0] ^= 1
	if bytes.Equal(g, TenantChain(a).Genesis()) {
		t.Fatal("Genesis exposes the chain's hash")
	}
}

func TestActorTypesArePerChain(t *testing.T) {
	e := sampleEntry()
	e.ActorType = ActorOrgUser
	if err := e.validate(Platform.actors); err == nil {
		t.Fatal("org_user accepted on the platform chain")
	}
	if err := e.validate(TenantChain("01a2a38d-0000-7000-8000-00000000000a").actors); err != nil {
		t.Fatalf("org_user refused on a tenant chain: %v", err)
	}
}

// VerifyFrom refuses a seq 0 anchor other than the genesis, and a negative
// one, before reading the log.
func TestVerifyFromChecksTheGenesisAnchor(t *testing.T) {
	c := TenantChain("01a2a38d-0000-7000-8000-00000000000a")
	for _, a := range []Anchor{{Seq: 0, Hash: make([]byte, 32)}, {Seq: -1, Hash: c.Genesis()}} {
		if _, err := c.VerifyFrom(t.Context(), nil, a, 0); !IsTampered(err) {
			t.Fatalf("anchor %+v: %v", a, err)
		}
	}
}
