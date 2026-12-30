# METADATA
# custom:
#   account_access: open
#   operation: write
# title: Delete endpoint
# description: Policy for deleting a catalog endpoint
package identity.endpoint.delete

import data.common.operation
import data.common.service_delegation

# Delete endpoint.
#
# The `input.existing.endpoint` is the stored endpoint object (Endpoint):
#   id:          string            Endpoint ID.
#   interface:   string            The interface (public, internal, admin).
#   region_id:   string (optional) The ID of the region.
#   service_id:  string            The UUID of the service.
#   url:         string            The endpoint URL.
#   enabled:     bool              Whether the endpoint appears in the catalog.
#
# The `input.target` is null
#
default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	operation.holds_action("identity:endpoint:delete", {})
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
