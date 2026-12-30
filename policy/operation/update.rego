# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for updating a resource of an operation on the table
package operation.update

import data.common.operation
import data.common.service_delegation

# Update a resource.
#
# The `input.existing.resource` is the stored resource, the
# `input.target.resource` the change. A change that moves the resource (a new
# `domain_id` or `project_id`) needs the role where it ends up as well.
default allow := false

allow if {
	operation.holds(input.existing.resource)
	operation.holds(moved)
	service_delegation.write_access
}

# The resource as it is after the change.
moved := object.union(input.existing.resource, object.filter(input.target.resource, ["domain_id", "project_id"]))

violation contains {"field": "operation", "msg": "the operation is unknown."} if not operation.known

violation contains service_delegation.refusal if service_delegation.delegated_service

violation contains {"field": "role", "msg": "the operation requires a role where the resource sits and where it is moved to."} if {
	operation.known
	not allow
}
