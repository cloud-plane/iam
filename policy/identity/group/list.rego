# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for listing identity groups
package identity.group.list

import data.common.grant
import data.common.identity_domain

# List identity groups.
#
# The `input.target.group` contains query parameters:
#   domain_id: string (optional)  Filter users by Domain ID.
#   name:      string (optional)  Filter users by Name.
#
# The `input.existing` is null
#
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
	identity_domain.holds_on_domain("reader")
}

violation contains {"field": "domain_id", "msg": "listing user groups in domain different to the domain scope requires `admin` role."} if {
	not grant.anywhere("admin")
	grant.anywhere("manager")
	not identity_domain.domain_matches_domain_scope
}

violation contains {"field": "domain_id", "msg": "listing user groups requires a reader role with the domain scope."} if {
	not grant.anywhere("admin")
	not grant.anywhere("reader")
	identity_domain.domain_matches_domain_scope
}
