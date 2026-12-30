# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for checking user roles in a project
package identity.project.user.role.check

import data.common.assignment
import data.common.grant

# Check whether the user has a role assigned on the project.

default allow := false

allow if {
	grant.anywhere("admin")
}

allow if {
	input.credentials.is_admin
}

allow if {
	grant.system("reader")
}

allow if {
	grant.anywhere("reader")
	assignment.project_user_role_domain_matches
}

violation contains {"field": "domain_id", "msg": "checking project-user-role assignment requires domain scope matching the domain of all targets."} if {
	not assignment.project_user_role_domain_matches
}
