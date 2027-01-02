# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for listing roles of a user in a project
package identity.project.user.role.list

import data.common.assignment
import data.common.grant

# List direct (non-effective) user roles on the project.
#
# The `input.target` contains resolved project and user objects:
#   project:   `Project`   Resolved Project
#   user:      `User`      Resolved User
#
# The `input.existing` is null
#
default allow := false

allow if {
	grant.global("admin")
}

allow if {
	input.credentials.is_admin
}

allow if {
	grant.system("reader")
}

allow if {
	assignment.project_user_role_domain_matches_held("reader")
}

violation contains {"field": "domain_id", "msg": "checking project-user-role assignment requires domain scope matching the domain of all targets."} if {
	not assignment.project_user_role_domain_matches_held("reader")
}
