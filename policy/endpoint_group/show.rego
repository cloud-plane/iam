# METADATA
# custom:
#   account_access: open
#   operation: read
# title: Show endpoint group
# description: Policy for fetching a single endpoint group
package identity.endpoint_group.show

import data.common.grant

# Show endpoint group.
#
# The `input.existing.endpoint_group` is the stored endpoint group.
#
# The `input.target` is null
#
# Python keystone: `identity:get_endpoint_group`.
default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	grant.anywhere("admin")
}

allow if {
	input.credentials.is_admin
}

# METADATA
# description: "System readers may read endpoint groups"
allow if {
	grant.system("reader")
}
