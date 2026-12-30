# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for revoking roles from groups on system
package identity.system.group.role.revoke

import data.common.grant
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

violation contains {"field": "system", "msg": "revoking a role from a group on the system requires admin role."} if {
	not grant.anywhere("admin")
}

violation contains service_delegation.refusal if service_delegation.delegated_service
