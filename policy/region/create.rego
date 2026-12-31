# METADATA
# custom:
#   account_access: open
#   operation: write
# title: Create region
# description: Policy for creating a catalog region
package identity.region.create

import data.common.operation
import data.common.service_delegation

# Create region.
#
# The `input.target.region` is the new region object (RegionCreate):
#   id:                 string (optional)  The region ID.
#   description:        string (optional)  The region description.
#   parent_region_id:   string (optional)  The ID of the parent region.
#
# The `input.existing` is null
#
default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	operation.holds_action("identity:region:create", {})
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
