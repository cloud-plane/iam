# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for checking user roles on a domain
package identity.domain.user.role.check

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
	assignment.domain_user_role_domain_matches_held("reader")
}

violation contains {"field": "domain_id", "msg": "checking domain-user-role assignment requires domain scope matching the domain of all targets."} if {
	not assignment.domain_user_role_domain_matches_held("reader")
}
