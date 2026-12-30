# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for granting roles to users in a project
package identity.project.user.role.grant

import data.common.grant
import data.common.identity_role
import data.common.service_delegation

# Grant user a role on a project

default allow := false

# The role being granted is global or belongs to the domain of the project.
role_of_project_domain if input.target.role.domain_id in {null, input.target.project.domain_id}

holds_on_project_domain if {
	grant.any_on_domain(input.target.project.domain_id)
	role_of_project_domain
}

allow if {
	grant.anywhere("admin")
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

allow if {
	grant.domain("manager", input.target.project.domain_id)
	role_of_project_domain
	identity_role.domain_managed_target_role
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": "granting a role to a user on a project requires admin or manager role in the domain scope."} if {
	not grant.anywhere("admin")
	not grant.anywhere("manager")
}

violation contains {"field": "role", "msg": "granting a role to a user on a project as a manager is limited to the manager, member and reader roles."} if {
	not grant.anywhere("admin")
	not identity_role.domain_managed_target_role
}

violation contains {"field": "domain_id", "msg": "granting a role to a user on a project requires domain scope matching the domain_id of the target project and role (or a global role)."} if {
	not holds_on_project_domain
}

violation contains service_delegation.refusal if service_delegation.delegated_service
