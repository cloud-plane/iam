# METADATA
# custom:
#   account_access: open
#   operation: read
# title: List endpoint groups
# description: Policy for listing endpoint groups
package identity.endpoint_group.list

import data.common.grant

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
