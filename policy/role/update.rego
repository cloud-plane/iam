# METADATA
# custom:
#   account_access: open
#   operation: write
# title: Update role
# description: Policy for updating a role
package identity.role.update

import data.common.grant
import data.common.identity_role
import data.common.service_delegation

# Update role.
#
# The `input.target.role` is the update patch (RoleUpdate):
#   description: string (optional)  Role description.
#   name:        string (optional)  Role name.
#
# The `input.existing.role` is the stored role object (Role):
#   description:  string (optional)  Role description.
#   domain_id:    string (optional)  Role domain ID.
#   id:           string            Role ID.
#   name:         string            Role name.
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

# METADATA
# description: "`Manager` is allowed for global roles and roles belonging to the scope domain."
allow if {
	grant.anywhere("manager")
	identity_role.own_role_or_global_role
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
