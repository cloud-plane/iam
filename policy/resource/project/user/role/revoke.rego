# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for revoking roles from users in a project
package identity.project.user.role.revoke

import data.common.assignment
import data.common.identity_role
import data.common.service_delegation

# Revoke user a role on a project

default allow := false

allow if {
	"admin" in input.credentials.roles
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

allow if {
	"manager" in input.credentials.roles
	assignment.project_role_domain_matches
	identity_role.domain_managed_target_role
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": "revoking a role from a user on a project requires admin or manager role in the domain scope."} if {
	not "admin" in input.credentials.roles
	not "manager" in input.credentials.roles
}

violation contains {"field": "role", "msg": "revoking a role from a user on a project as a manager is limited to the manager, member and reader roles."} if {
	not "admin" in input.credentials.roles
	not identity_role.domain_managed_target_role
}

violation contains {"field": "domain_id", "msg": "revoking a role from a user on a project requires domain scope matching the domain_id of the target project and role (or a global role)."} if {
	not assignment.project_role_domain_matches
}

violation contains service_delegation.refusal if service_delegation.delegated_service
