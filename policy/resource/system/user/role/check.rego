# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for checking user roles on system
package identity.system.user.role.check

import data.common.grant

# Check whether the user has a role assigned on the system.

default allow := false

allow if {
	grant.anywhere("admin")
}

allow if {
	input.credentials.is_admin
}

allow if {
	grant.system("reader")
}

violation contains {"field": "system", "msg": "checking system-user-role assignment requires admin role."} if {
	not grant.anywhere("admin")
}

violation contains {"field": "system", "msg": "checking system-user-role assignment requires system scope for reader role."} if {
	grant.anywhere("reader")
	not grant.system_any
}
