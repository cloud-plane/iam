# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for deleting a resource of an operation on the table
package operation.delete

import data.common.operation
import data.common.service_delegation

# Delete a resource. Input as for `operation/show`.
default allow := false

allow if {
	operation.holds(input.existing.resource)
	service_delegation.write_access
}

violation contains {"field": "operation", "msg": "the operation is unknown."} if not operation.known

violation contains service_delegation.refusal if service_delegation.delegated_service

violation contains {"field": "role", "msg": "the operation requires a role where the resource sits."} if {
	operation.known
	not operation.holds(input.existing.resource)
}
