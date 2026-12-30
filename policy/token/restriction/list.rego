# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for listing token restrictions
package identity.token.token_restriction.list

import data.common.grant
import data.common.token

# List token restrictions.
#
# The `input.target.restriction` contains query parameters (TokenRestrictionListParameters):
#   domain_id:    string (optional)  Domain id.
#   user_id:      string (optional)  User id.
#   project_id:   string (optional)  Project id.
#
# The `input.existing` is null
#
default allow := false

allow if {
	grant.anywhere("admin")
}

allow if {
	grant.anywhere("manager")
}

allow if {
	grant.anywhere("member")
	token.own_token_restriction
}

violation contains {"field": "domain_id", "msg": "showing token restrictions requires `admin` role."} if {
	token.foreign_token_restriction
	not grant.anywhere("admin")
}
