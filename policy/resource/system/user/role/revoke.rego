# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for revoking roles from users on system
package identity.system.user.role.revoke

import data.common.grant
import data.common.service_delegation

# Revoke user a role on the system scope.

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
	grant.system("manager")
	service_delegation.write_access
}

violation contains {"field": "system", "msg": "revoking a role from a user on the system requires admin role."} if {
	not grant.anywhere("admin")
}

violation contains {"field": "system", "msg": "revoking a role from a user on the system requires system scope for manager role."} if {
	grant.anywhere("manager")
	not grant.system_any
}

violation contains service_delegation.refusal if service_delegation.delegated_service
