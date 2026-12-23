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
	// PlatformOrganizationsInviteOwner invites the first owner of an
	// organization that has none (unit 2.4).
	PlatformOrganizationsInviteOwner Action = "platform.organizations.invite_owner"
)

// Organization realm actions (unit 2.3). Every one needs aal 2: MFA is
// mandatory for organization accounts.
const (
	OrgCatalogRead     Action = "org.authz_catalog.read"
	OrgBranchesRead    Action = "org.branches.read"
	OrgDepartmentsRead Action = "org.departments.read"
	OrgMembersRead     Action = "org.members.read"
)

// RolePlatformAdmin is held by every platform administrator until finer
// platform roles are introduced (Phase 2 administration).
const RolePlatformAdmin = "platform_admin"

// Organization roles. A membership's role r maps to the policy role
// "org_" + r (see OrgRole).
const (
	RoleOrgOwner             = "org_owner"
	RoleOrgAdmin             = "org_admin"
	RoleOrgBranchAdmin       = "org_branch_admin"
	RoleOrgDepartmentManager = "org_department_manager"
	RoleOrgEmployee          = "org_employee"
	RoleOrgCustomer          = "org_customer"
)

// OrgRole returns the policy role for a stored membership role, or "" for
// an unknown one (which then grants nothing).
func OrgRole(membershipRole string) string {
	switch r := "org_" + membershipRole; r {
	case RoleOrgOwner, RoleOrgAdmin, RoleOrgBranchAdmin, RoleOrgDepartmentManager, RoleOrgEmployee, RoleOrgCustomer:
		return r
	}
	return ""
}

// Scope conditions. Resources carry their own ids and scope attributes
// (branch_id, department_id) from storage; principals carry the scope of
// their membership.
var (
	inOwnBranch     = []Condition{{Resource: "branch_id", Principal: "branch_id"}}
	inOwnDepartment = []Condition{{Resource: "department_id", Principal: "department_id"}}
	isOwnBranch     = []Condition{{Resource: "id", Principal: "branch_id"}}
	isOwnDepartment = []Condition{{Resource: "id", Principal: "department_id"}}
	isSelf          = []Condition{{Resource: "id", Principal: "id"}}
)

// DefaultPolicy returns the platform policy.
func DefaultPolicy() Policy {
	return Policy{
		Actions: []ActionSpec{
			{Name: PlatformCatalogRead, MinAAL: 2, Description: "Read the permission catalog"},
			{Name: PlatformOrganizationsRead, MinAAL: 2, Description: "List and view organizations"},
			{Name: PlatformOrganizationsCreate, MinAAL: 2, Description: "Create (provision) an organization"},
			{Name: PlatformOrganizationsSusp, MinAAL: 2, Description: "Suspend or reactivate an organization"},
			{Name: PlatformAuditLogRead, MinAAL: 2, Description: "Read the platform audit log"},
			{Name: PlatformOrganizationsInviteOwner, MinAAL: 2, Description: "Invite the first owner of an organization without one"},
			{Name: OrgCatalogRead, MinAAL: 2, Description: "Read the organization permission catalog"},
			{Name: OrgBranchesRead, MinAAL: 2, Description: "View branches"},
			{Name: OrgDepartmentsRead, MinAAL: 2, Description: "View departments"},
			{Name: OrgMembersRead, MinAAL: 2, Description: "View members and their roles"},
		},
		Roles: []Role{
			{Name: RolePlatformAdmin, Realm: RealmPlatform, Grants: []Grant{
				{Action: PlatformCatalogRead},
				{Action: PlatformOrganizationsRead},
				{Action: PlatformOrganizationsCreate},
				{Action: PlatformOrganizationsSusp},
				{Action: PlatformAuditLogRead},
				{Action: PlatformOrganizationsInviteOwner},
			}},
			{Name: RoleOrgOwner, Realm: RealmOrg, Grants: []Grant{
				{Action: OrgCatalogRead}, {Action: OrgBranchesRead}, {Action: OrgDepartmentsRead}, {Action: OrgMembersRead},
			}},
			{Name: RoleOrgAdmin, Realm: RealmOrg, Grants: []Grant{
				{Action: OrgCatalogRead}, {Action: OrgBranchesRead}, {Action: OrgDepartmentsRead}, {Action: OrgMembersRead},
			}},
			{Name: RoleOrgBranchAdmin, Realm: RealmOrg, Grants: []Grant{
				{Action: OrgBranchesRead, When: isOwnBranch},
				{Action: OrgDepartmentsRead, When: inOwnBranch},
				{Action: OrgMembersRead, When: inOwnBranch},
			}},
			{Name: RoleOrgDepartmentManager, Realm: RealmOrg, Grants: []Grant{
				{Action: OrgBranchesRead, When: isOwnBranch},
				{Action: OrgDepartmentsRead, When: isOwnDepartment},
				{Action: OrgMembersRead, When: inOwnDepartment},
			}},
			{Name: RoleOrgEmployee, Realm: RealmOrg, Grants: []Grant{
				{Action: OrgBranchesRead, When: isOwnBranch},
				{Action: OrgDepartmentsRead, When: isOwnDepartment},
				{Action: OrgMembersRead, When: isSelf},
			}},
			{Name: RoleOrgCustomer, Realm: RealmOrg, Grants: []Grant{
				{Action: OrgMembersRead, When: isSelf},
			}},
		},
	}
}
