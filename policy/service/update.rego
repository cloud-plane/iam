# METADATA
# custom:
#   account_access: open
#   operation: write
# title: Update service
# description: Policy for updating a catalog service
package identity.service.update

import data.common.operation
import data.common.service_delegation

# Update service.
#
# The `input.target.service` contains the fields to change (ServiceUpdate):
#   type:     string (optional)  New service type.
#   enabled:  bool (optional)    New enabled flag.
#   name:     string (optional)  New service name.
#
# The `input.existing.service` is the stored service object (Service), or
# null if it does not exist.
#
default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	operation.holds_action("identity:service:update", {})
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
