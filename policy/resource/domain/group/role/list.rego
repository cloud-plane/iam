# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for listing roles of a group on a domain
package identity.domain.group.role.list

import data.common.assignment
import data.common.grant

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
	assignment.domain_group_domain_matches_held("reader")
}

violation contains {"field": "domain_id", "msg": "listing domain-group-role assignment requires domain scope matching the domain of all targets."} if {
	not assignment.domain_group_domain_matches_held("reader")
}
