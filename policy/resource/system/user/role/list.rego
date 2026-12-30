# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for listing roles of a user on system
package identity.system.user.role.list

import data.common.grant

# List direct (non-effective) user roles on the system.
#
# The `input.target` contains resolved user object:
#   user:      `User`      Resolved User
#
# The `input.existing` is null
#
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

violation contains {"field": "system", "msg": "listing system-user-role assignment requires admin role."} if {
	not grant.anywhere("admin")
}

violation contains {"field": "system", "msg": "listing system-user-role assignment requires system scope for reader role."} if {
	grant.anywhere("reader")
	not grant.system_any
}
