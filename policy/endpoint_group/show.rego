# METADATA
# custom:
#   account_access: open
#   operation: read
# title: Show endpoint group
# description: Policy for fetching a single endpoint group
package identity.endpoint_group.show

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
	"admin" in input.credentials.roles
}

allow if {
	input.credentials.is_admin
}

# METADATA
# description: "System readers may read endpoint groups"
allow if {
	"reader" in input.credentials.roles
	input.credentials.system == "all"
}
