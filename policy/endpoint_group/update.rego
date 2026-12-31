# METADATA
# custom:
#   account_access: open
#   operation: write
# title: Update endpoint group
# description: Policy for updating an endpoint group
package identity.endpoint_group.update

import data.common.operation
import data.common.service_delegation

# Update endpoint group.
#
# The `input.target.endpoint_group` holds the changed fields (EndpointGroupUpdate).
#
# The `input.existing.endpoint_group` is the stored endpoint group.
#
# Python keystone: `identity:update_endpoint_group`.
default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	operation.holds_action("identity:endpoint_group:update", {})
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
