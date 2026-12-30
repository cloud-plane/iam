# METADATA
# custom:
#   account_access: open
#   operation: write
# title: Delete endpoint group
# description: Policy for deleting an endpoint group
package identity.endpoint_group.delete

import data.common.operation
import data.common.service_delegation

# Delete endpoint group.
#
# The `input.existing.endpoint_group` is the stored endpoint group.
#
# The `input.target` is null
#
# Python keystone: `identity:delete_endpoint_group`.
default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	operation.holds_action("identity:endpoint_group:delete", {})
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
