# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for creating a resource of an operation on the table
package operation.create

import data.common.operation
import data.common.service_delegation

# Create a resource.
#
# The `input.target.operation` is the name of the operation, the
# `input.target.resource` the new resource (`domain_id`, `project_id`).
default allow := false

allow if {
	operation.holds(input.target.resource)
	service_delegation.write_access
}

violation contains {"field": "operation", "msg": "the operation is unknown."} if not operation.known

violation contains service_delegation.refusal if service_delegation.delegated_service

violation contains {"field": "role", "msg": "the operation requires a role where the resource is created."} if {
	operation.known
	not operation.holds(input.target.resource)
}
