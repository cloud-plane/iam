# METADATA
# custom:
#   account_access: open
#   operation: write
# title: Update registered limit
# description: Policy for updating a registered limit
package identity.registered_limit.update

import data.common.grant
import data.common.service_delegation

# Update registered limit.
#
# The `input.target.registered_limit` is the patch (RegisteredLimitUpdate):
#   service_id:     string (optional)  New service ID.
#   region_id:      string (optional)  New region ID.
#   resource_name:  string (optional)  New resource name.
#   default_limit:  integer (optional) New default limit.
#   description:    string (optional)  New description.
#
# The `input.existing.registered_limit` is the stored object (RegisteredLimit):
#   id:             string             Registered limit ID.
#   service_id:     string             The ID of the service.
#   region_id:      string (optional)  The ID of the region.
#   resource_name:  string             The name of the resource.
#   default_limit:  integer            The default limit value.
#   description:    string (optional)  The description.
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
