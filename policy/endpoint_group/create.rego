# METADATA
# custom:
#   account_access: open
# title: Create endpoint group
# description: Policy for creating an endpoint group
package identity.endpoint_group.create

# Create endpoint group.
#
# The `input.target.endpoint_group` is the new endpoint group (EndpointGroupCreate): name, description, filters.
#
# The `input.existing` is null
#
# Python keystone: `identity:create_endpoint_group`.
default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	"admin" in input.credentials.roles
}

allow if {
	input.credentials.is_admin
}
