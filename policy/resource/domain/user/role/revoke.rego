# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for revoking roles from users on a domain
package identity.domain.user.role.revoke

import data.common.assignment
import data.common.grant
import data.common.identity_role
import data.common.service_delegation

default allow := false

allow if {
	grant.anywhere("admin")
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

allow if {
	grant.anywhere("manager")
	assignment.domain_user_role_domain_matches
	identity_role.domain_managed_target_role
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": "revoking a role from a user on a domain requires admin or manager role in the domain scope."} if {
	not grant.anywhere("admin")
	not grant.anywhere("manager")
}

violation contains {"field": "role", "msg": "revoking a role from a user on a domain as a manager is limited to the manager, member and reader roles."} if {
	not grant.anywhere("admin")
	not identity_role.domain_managed_target_role
}

violation contains {"field": "domain_id", "msg": "revoking a role from a user on a domain requires domain scope matching the domain_id of the target domain, user and role (or a global role)."} if {
	not assignment.domain_user_role_domain_matches
}

violation contains service_delegation.refusal if service_delegation.delegated_service
