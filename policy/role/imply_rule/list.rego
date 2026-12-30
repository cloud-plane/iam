# METADATA
# custom:
#   account_access: open
#   operation: read
# title: List role imply rules
# description: Policy for listing role imply rules
package identity.role.imply_rule.list

import data.common.grant

# List role imply rules.
#
# The `input.target` is null (no filters)
#
# The `input.existing` is null
#
default allow := false

# METADATA
# description: "`Admin` role is allowed"
allow if {
	grant.anywhere("admin")
}

# METADATA
# description: "System admin is allowed"
allow if {
	input.credentials.is_admin
}

# METADATA
# description: "`reader` role with system scope is allowed"
allow if {
	grant.system("reader")
}

violation contains {"field": "", "msg": "listing role imply rules requires `admin` role or `reader` role with system scope."} if {
	not grant.anywhere("admin")
	not input.credentials.is_admin
}
