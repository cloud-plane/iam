# METADATA
# custom:
#   account_access: open
# title: Delete endpoint group
# description: Policy for deleting an endpoint group
package identity.endpoint_group.delete

# Delete endpoint group.
#
# The `input.existing.endpoint_group` is the stored endpoint group.
#
# The `input.target` is null
#
# Python keystone: `identity:delete_endpoint_group`.
default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	"admin" in input.credentials.roles
}

allow if {
	input.credentials.is_admin
}
