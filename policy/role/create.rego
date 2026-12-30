# METADATA
# custom:
#   account_access: open
#   operation: write
# title: Create role
# description: Policy for creating role
package identity.role.create

import data.common.grant
import data.common.service_delegation

# Create role.
#
# The `input.target.role` is the new role object (RoleCreate):
#   description:  string (optional)  The role description.
#   domain_id:    string (optional)  The domain ID of the role.
#   name:         string            The role name.
#
# The `input.existing` is null
#
default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	grant.anywhere("admin")
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
