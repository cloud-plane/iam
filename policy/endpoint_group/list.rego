# METADATA
# custom:
#   account_access: open
#   operation: read
# title: List endpoint groups
# description: Policy for listing endpoint groups
package identity.endpoint_group.list

import data.common.operation

# List endpoint groups.
#
# The `input.target.endpoint_group` contains the query parameters (name).
#
# The `input.existing` is null
#
# Python keystone: `identity:list_endpoint_groups`.
default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	operation.holds_action("identity:endpoint_group:list", {})
}

allow if {
	input.credentials.is_admin
}
