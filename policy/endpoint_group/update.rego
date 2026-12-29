# METADATA
# custom:
#   account_access: open
# title: Update endpoint group
# description: Policy for updating an endpoint group
package identity.endpoint_group.update

# Update endpoint group.
#
# The `input.target.endpoint_group` holds the changed fields (EndpointGroupUpdate).
#
# The `input.existing.endpoint_group` is the stored endpoint group.
#
# Python keystone: `identity:update_endpoint_group`.
default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	"admin" in input.credentials.roles
}

allow if {
	input.credentials.is_admin
}
