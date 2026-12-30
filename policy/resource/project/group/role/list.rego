# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for listing roles of a group on a project
package identity.project.group.role.list

import data.common.assignment
import data.common.grant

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
	assignment.project_group_domain_matches
}

violation contains {"field": "domain_id", "msg": "listing project-group-role assignment requires domain scope matching the domain of all targets."} if {
	not assignment.project_group_domain_matches
}
