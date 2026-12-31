# METADATA
# custom:
#   account_access: open
#   operation: write
# title: Delete role
# description: Policy for deleting a role
package identity.role.delete

import data.common.grant
import data.common.service_delegation

# Show role.
#
# The `input.existing.role` is the stored role object (Role):
#   description:  string (optional)  Role description.
#   domain_id:    string (optional)  Role domain ID.
#   id:           string            Role ID.
#   name:         string            Role name.
#
# The `input.target` is null
#
default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	grant.global("admin")
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

# METADATA
# description: "`Manager` is allowed for roles of the domain they manage. A global role
#   is shared by every domain."
allow if {
	# The stored role only: `input.target` is what the caller sent.
	grant.domain("manager", input.existing.role.domain_id)
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
