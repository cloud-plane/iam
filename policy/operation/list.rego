# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for listing resources of an operation on the table
package operation.list

import data.common.operation

# List resources.
#
# The `input.target.operation` is the name of the operation, the
# `input.target.query` the query parameters of the listing:
#   domain_id:   string (optional)  Resources of this domain.
#   project_id:  string (optional)  Resources of this project.
#
# The listing is judged on the place the query names: a `project_id` needs the
# role on that project, a `domain_id` on that domain, none the role on the
# system. A caller without it names the place; it is refused, not narrowed.
#
# The listing is not narrowed to what the caller may see: `filters` is empty.
default allow := false

allow if {
	object.get(input.target.query, "project_id", null) != null
	operation.holds({"project_id": input.target.query.project_id})
	_domain_of_query_is_held
}

# A query that names a domain too must hold it as well.
_domain_of_query_is_held if object.get(input.target.query, "domain_id", null) == null

_domain_of_query_is_held if operation.holds({"domain_id": input.target.query.domain_id})

allow if {
	object.get(input.target.query, "project_id", null) == null
	object.get(input.target.query, "domain_id", null) != null
	operation.holds({"domain_id": input.target.query.domain_id})
}

# Neither named: the role has to count on every resource.
allow if {
	object.get(input.target.query, "project_id", null) == null
	object.get(input.target.query, "domain_id", null) == null
	operation.holds_everywhere
}

filters := {}

violation contains {"field": "operation", "msg": "the operation is unknown."} if not operation.known

violation contains {"field": "domain_id", "msg": "listing without a domain_id or project_id requires the role on the system."} if {
	operation.known
	object.get(input.target.query, "project_id", null) == null
	object.get(input.target.query, "domain_id", null) == null
	not operation.holds_everywhere
}

violation contains {"field": "role", "msg": "the operation requires a role where the query points."} if {
	operation.known
	not allow
	object.get(input.target.query, "project_id", null) != null
}

violation contains {"field": "role", "msg": "the operation requires a role where the query points."} if {
	operation.known
	not allow
	object.get(input.target.query, "project_id", null) == null
	object.get(input.target.query, "domain_id", null) != null
}
