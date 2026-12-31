# METADATA
# custom:
#   account_access: open
#   operation: write
# title: Create endpoint
# description: Policy for creating a catalog endpoint
package identity.endpoint.create

import data.common.operation
import data.common.service_delegation

# Create endpoint.
#
# The `input.target.endpoint` is the new endpoint object (EndpointCreate):
#   interface:   string            The interface (public, internal, admin).
#   region_id:   string (optional) The ID of the region.
#   service_id:  string            The UUID of the service.
#   url:         string            The endpoint URL.
#   enabled:     bool              Whether the endpoint appears in the catalog.
#
# The `input.existing` is null
#
default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	operation.holds_action("identity:endpoint:create", {})
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
