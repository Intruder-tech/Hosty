package identity

import (
	"net/http"

	"github.com/Intruder-tech/Hosty/services/core-api/internal/authz"
)

// PlatformPrincipal is the authz.PrincipalFunc for platform admins: it maps
// the session RequireSession attached (never client input) to a principal.
// Every platform admin holds authz.RolePlatformAdmin until finer platform
// roles exist.
func PlatformPrincipal(r *http.Request) (authz.Principal, bool) {
	ses, ok := SessionFromContext(r.Context())
	if !ok || ses.AdminID == "" {
		return authz.Principal{}, false
	}
	return authz.Principal{
		Realm:  authz.RealmPlatform,
		Kind:   "platform_admin",
		ID:     ses.AdminID,
		AAL:    ses.AAL,
		AuthAt: ses.AuthAt,
		Roles:  []string{authz.RolePlatformAdmin},
	}, true
}
