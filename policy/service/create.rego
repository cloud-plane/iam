# METADATA
# custom:
#   account_access: open
#   operation: write
# title: Create service
# description: Policy for creating a catalog service
package identity.service.create

import data.common.operation
import data.common.service_delegation

# Create service.
#
# The `input.target.service` is the new service object (ServiceCreate):
#   type:     string (optional)  The service type.
#   enabled:  bool               Whether the service appears in the catalog.
#   name:     string (optional)  The service name.
#
# The `input.existing` is null
#
default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	operation.holds_action("identity:service:create", {})
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
