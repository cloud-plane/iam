# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for viewing identity group details
package identity.group.show

import data.common.grant
import data.common.identity_domain

# Show identity group.
#
# The `input.existing.group` is the stored group object (Group):
#   domain_id:    string        Group domain ID.
#   description:  string (optional) Group description.
#   id:           string        Group ID.
#   name:         string        Group name.
#
# The `input.target` is null
#
default allow := false

allow if {
	grant.global("admin")
}

allow if {
	grant.system("reader")
}

allow if {
	identity_domain.holds_on_domain("reader")
}

violation contains {"field": "domain_id", "msg": "reading a user group in domain different to the domain scope requires `admin` role."} if {
	not grant.global("admin")
	grant.anywhere("manager")
	not identity_domain.domain_matches_domain_scope
}

violation contains {"field": "domain_id", "msg": "reading a user group requires a reader role with the domain scope."} if {
	not grant.global("admin")
	not grant.anywhere("reader")
	identity_domain.domain_matches_domain_scope
}
