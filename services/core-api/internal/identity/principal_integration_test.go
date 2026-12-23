package identity

import (
	"encoding/json"
	"net/http"
	"testing"
)

// The authorization API sees the platform admin as a principal derived from
// the session: roles and permissions require a fully authenticated session.
func TestAuthzRoutesUseSessionPrincipal(t *testing.T) {
	e := newEnv(t)
	pending := e.login(adminPassword)
	for _, path := range []string{"/platform/v1/authz/me", "/platform/v1/authz/catalog"} {
		if got := e.status(path, pending); got != http.StatusForbidden {
			t.Fatalf("%s with aal 1: %d, want 403", path, got)
		}
		if got := e.status(path, ""); got != http.StatusUnauthorized {
			t.Fatalf("%s unauthenticated: %d, want 401", path, got)
		}
	}
	full := e.loginMFA()
	resp := e.do(http.MethodGet, "/platform/v1/authz/me", "", full)
	var me struct {
		Realm   string   `json:"realm"`
		Kind    string   `json:"kind"`
		Roles   []string `json:"roles"`
		Actions []string `json:"actions"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&me); err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("me: %d %v", resp.StatusCode, err)
	}
	if me.Realm != "platform" || me.Kind != "platform_admin" || len(me.Roles) != 1 || me.Roles[0] != "platform_admin" ||
		len(me.Actions) != 6 { // every platform action
		t.Fatalf("me: %+v", me)
	}
	if got := e.status("/platform/v1/authz/catalog", full); got != http.StatusOK {
		t.Fatalf("catalog: %d", got)
	}
}
