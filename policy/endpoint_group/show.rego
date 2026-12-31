# METADATA
# custom:
#   account_access: open
#   operation: read
# title: Show endpoint group
# description: Policy for fetching a single endpoint group
package identity.endpoint_group.show

import data.common.operation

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
	operation.holds_action("identity:endpoint_group:show", {})
}

allow if {
	input.credentials.is_admin
}
