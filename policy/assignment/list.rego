# METADATA
# custom:
#   account_access: open
#   operation: read
# title: List role assignments
# description: Policy for listing identity assignments
package identity.assignment.list

import data.common.grant

# List role assignments.
#
# The `input.target.assignment` contains query parameters (RoleAssignmentListParameters):
#   scope.domain.id: string (optional)  Filters the response by a domain ID.
#   group_id:     string (optional)  Filters the response by a group ID.
#   effective:    bool (optional)    Returns the effective assignments.
#   project_id:   string (optional)  Filters the response by a project ID.
#   role_id:      string (optional)  Filters the response by a role ID.
#   user_id:      string (optional)  Filters the response by a user ID.
#   include_names: bool (optional)    Include names of entities.
#
# The `input.existing` is null
#
default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	grant.anywhere("admin")
}

# METADATA
# description: "'reader' in the system scope can list any role assignments."
allow if grant.system("reader")

# METADATA
# description: "`Manager` is allowed if the request is scoped to their domain and all other filters match that domain."
allow if {
	grant.domain("manager", input.target.assignment.domain_id)

	# The query drops the domain filter when a project is named too.
	object.get(input.target, ["assignment", "scope.project.id"], null) == null
}

allow if {
	grant.domain("manager", input.target.assignment["scope.domain.id"])

	object.get(input.target, ["assignment", "scope.project.id"], null) == null
}
