# METADATA
# custom:
#   account_access: open
#   operation: read
# description: |
#   Policy for showing a resource of an operation on the table. Declared
#   `open`: the table marks the operations that need `openstack:account`
#   (`protected`), and `common.operation` enforces it per operation.
package operation.show

import data.common.operation

# Show a resource.
#
# The `input.target.operation` is the name of the operation, the
# `input.existing.resource` the stored resource:
#   id:          string            Id of the resource.
#   domain_id:   string (optional) Domain it belongs to.
#   project_id:  string (optional) Project it belongs to.
#
default allow := false

allow if operation.holds(input.existing.resource)

violation contains {"field": "operation", "msg": "the operation is unknown."} if not operation.known

violation contains {"field": "role", "msg": "the operation requires a role where the resource sits."} if {
	operation.known
	not allow
}
