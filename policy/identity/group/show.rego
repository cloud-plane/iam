# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for viewing identity group details
package identity.group.show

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
	"admin" in input.credentials.roles
}

allow if {
	"reader" in input.credentials.roles
	input.credentials.system == "all"
}

allow if {
	"reader" in input.credentials.roles
	identity_domain.domain_matches_domain_scope
}

violation contains {"field": "domain_id", "msg": "reading a user group in domain different to the domain scope requires `admin` role."} if {
	not "admin" in input.credentials.roles
	"manager" in input.credentials.roles
	not identity_domain.domain_matches_domain_scope
}

violation contains {"field": "domain_id", "msg": "reading a user group requires a reader role with the domain scope."} if {
	not "admin" in input.credentials.roles
	not "reader" in input.credentials.roles
	identity_domain.domain_matches_domain_scope
}
