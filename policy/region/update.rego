# METADATA
# custom:
#   account_access: open
#   operation: write
# title: Update region
# description: Policy for updating a catalog region
package identity.region.update

import data.common.operation
import data.common.service_delegation

# Update region.
#
# The `input.target.region` contains the fields to change (RegionUpdate):
#   description:        string (optional)  New region description.
#   parent_region_id:   string (optional)  New parent region ID.
#
# The `input.existing.region` is the stored region object (Region), or
# null if it does not exist.
#
default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	operation.holds_action("identity:region:update", {})
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
