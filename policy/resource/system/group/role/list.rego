# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for listing roles of a group on system
package identity.system.group.role.list

import data.common.grant

default allow := false

allow if {
	grant.global("admin")
}

allow if {
	input.credentials.is_admin
}

allow if {
	grant.system("reader")
}

violation contains {"field": "system", "msg": "listing system-group-role assignment requires admin role."} if {
	not grant.global("admin")
}

violation contains {"field": "system", "msg": "listing system-group-role assignment requires system scope for reader role."} if {
	grant.anywhere("reader")
	not grant.system_any
}
