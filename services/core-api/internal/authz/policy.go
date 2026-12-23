package authz

// Platform policy: the permission catalog and the roles. Changing it is a
// reviewed code change (ADR-007); a new protected operation first adds its
// action here, then grants it to the roles that need it.

// Platform realm actions.
const (
	PlatformCatalogRead         Action = "platform.authz_catalog.read"
	PlatformOrganizationsRead   Action = "platform.organizations.read"
	PlatformOrganizationsCreate Action = "platform.organizations.create"
	PlatformOrganizationsSusp   Action = "platform.organizations.suspend"
	PlatformAuditLogRead        Action = "platform.audit_log.read"
)

// RolePlatformAdmin is held by every platform administrator until finer
// platform roles are introduced (Phase 2 administration).
const RolePlatformAdmin = "platform_admin"

// DefaultPolicy returns the platform policy. Organization-realm actions and
// roles arrive with org identities (Phase 2).
func DefaultPolicy() Policy {
	return Policy{
		Actions: []ActionSpec{
			{Name: PlatformCatalogRead, MinAAL: 2, Description: "Read the permission catalog"},
			{Name: PlatformOrganizationsRead, MinAAL: 2, Description: "List and view organizations"},
			{Name: PlatformOrganizationsCreate, MinAAL: 2, Description: "Create (provision) an organization"},
			{Name: PlatformOrganizationsSusp, MinAAL: 2, Description: "Suspend or reactivate an organization"},
			{Name: PlatformAuditLogRead, MinAAL: 2, Description: "Read the platform audit log"},
		},
		Roles: []Role{
			{Name: RolePlatformAdmin, Realm: RealmPlatform, Grants: []Grant{
				{Action: PlatformCatalogRead},
				{Action: PlatformOrganizationsRead},
				{Action: PlatformOrganizationsCreate},
				{Action: PlatformOrganizationsSusp},
				{Action: PlatformAuditLogRead},
			}},
		},
	}
}
