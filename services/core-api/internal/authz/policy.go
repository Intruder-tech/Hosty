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
	// Invitations (unit 2.4b). The resource is the invitation, with the
	// branch_id and department_id it grants; OrgRoleCeiling also applies.
	OrgInvitationsCreate Action = "org.invitations.create"
	OrgInvitationsRead   Action = "org.invitations.read"
	OrgInvitationsRevoke Action = "org.invitations.revoke"
	// OrgMembersManage changes a member's role and scope, disables and
	// enables the account and resets its second factor (unit 2.6a). The
	// resource is the member with its current scope (and, for a role
	// change, the new scope too); OrgRoleCeiling also applies.
	OrgMembersManage Action = "org.members.manage"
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

// orgRank orders the organization roles for OrgRoleCeiling.
var orgRank = map[string]int{
	RoleOrgOwner: 5, RoleOrgAdmin: 4, RoleOrgBranchAdmin: 3, RoleOrgDepartmentManager: 2, RoleOrgEmployee: 1, RoleOrgCustomer: 0,
}

// OrgRoleCeiling reports whether a holder of policy role holder may grant
// membership role granted (invite to it, or revoke such an invitation).
// Owners may grant any role, including owner; every other role only roles
// strictly below its own. Unknown roles grant nothing.
func OrgRoleCeiling(holder, granted string) bool {
	h, ok := orgRank[holder]
	g, ok2 := orgRank[OrgRole(granted)]
	if !ok || !ok2 {
		return false
	}
	return holder == RoleOrgOwner || h > g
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
			{Name: PlatformOrganizationsCreate, MinAAL: 2, RecentAuth: true, Description: "Create (provision) an organization"},
			{Name: PlatformOrganizationsSusp, MinAAL: 2, RecentAuth: true, Description: "Suspend or reactivate an organization"},
			{Name: PlatformAuditLogRead, MinAAL: 2, Description: "Read the platform audit log"},
			{Name: PlatformOrganizationsInviteOwner, MinAAL: 2, RecentAuth: true, Description: "Invite the first owner of an organization without one"},
			{Name: OrgCatalogRead, MinAAL: 2, Description: "Read the organization permission catalog"},
			{Name: OrgBranchesRead, MinAAL: 2, Description: "View branches"},
			{Name: OrgDepartmentsRead, MinAAL: 2, Description: "View departments"},
			{Name: OrgMembersRead, MinAAL: 2, Description: "View members and their roles"},
			{Name: OrgInvitationsCreate, MinAAL: 2, RecentAuth: true, Description: "Invite people to the organization"},
			{Name: OrgInvitationsRead, MinAAL: 2, Description: "View invitations"},
			{Name: OrgInvitationsRevoke, MinAAL: 2, Description: "Revoke pending invitations"},
			{Name: OrgMembersManage, MinAAL: 2, RecentAuth: true, Description: "Change members' roles, disable or enable accounts, reset second factors"},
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
				{Action: OrgInvitationsCreate}, {Action: OrgInvitationsRead}, {Action: OrgInvitationsRevoke},
				{Action: OrgMembersManage},
			}},
			{Name: RoleOrgAdmin, Realm: RealmOrg, Grants: []Grant{
				{Action: OrgCatalogRead}, {Action: OrgBranchesRead}, {Action: OrgDepartmentsRead}, {Action: OrgMembersRead},
				{Action: OrgInvitationsCreate}, {Action: OrgInvitationsRead}, {Action: OrgInvitationsRevoke},
				{Action: OrgMembersManage},
			}},
			{Name: RoleOrgBranchAdmin, Realm: RealmOrg, Grants: []Grant{
				{Action: OrgBranchesRead, When: isOwnBranch},
				{Action: OrgDepartmentsRead, When: inOwnBranch},
				{Action: OrgMembersRead, When: inOwnBranch},
				{Action: OrgInvitationsCreate, When: inOwnBranch},
				{Action: OrgInvitationsRead, When: inOwnBranch},
				{Action: OrgInvitationsRevoke, When: inOwnBranch},
				{Action: OrgMembersManage, When: inOwnBranch},
			}},
			{Name: RoleOrgDepartmentManager, Realm: RealmOrg, Grants: []Grant{
				{Action: OrgBranchesRead, When: isOwnBranch},
				{Action: OrgDepartmentsRead, When: isOwnDepartment},
				{Action: OrgMembersRead, When: inOwnDepartment},
				{Action: OrgInvitationsCreate, When: inOwnDepartment},
				{Action: OrgInvitationsRead, When: inOwnDepartment},
				{Action: OrgInvitationsRevoke, When: inOwnDepartment},
				{Action: OrgMembersManage, When: inOwnDepartment},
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
