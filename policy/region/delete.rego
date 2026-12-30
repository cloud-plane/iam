# METADATA
# custom:
#   account_access: open
#   operation: write
# title: Delete region
# description: Policy for deleting a catalog region
package identity.region.delete

import data.common.operation
import data.common.service_delegation

# Delete region.
#
# The `input.existing.region` is the stored region object (Region):
#   id:                 string             Region ID.
#   description:        string (optional)  The region description.
#   parent_region_id:   string (optional)  The ID of the parent region.
#
# The `input.target` is null
#
default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	operation.holds_action("identity:region:delete", {})
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
