# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for viewing token restriction details
package identity.token.token_restriction.show

import data.common.grant
import data.common.token

# Show single token restriction.
#
# The `input.existing.restriction` is the stored restriction object (TokenRestriction):
#   allow_renew:    bool            Allow token renew.
#   allow_rescope:  bool            Allow token rescope.
#   domain_id:      string          Domain ID the token restriction belongs to.
#   id:             string          Token restriction ID.
#   project_id:     string (optional) Project ID that the token must be bound to.
#   user_id:        string (optional) User ID that the token must be bound to.
#   roles:          array            Bound token roles.
#
# The `input.target` is null
#
default allow := false

allow if {
	grant.anywhere("admin")
}

allow if {
	token.own_token_restriction
	grant.anywhere("manager")
}

violation contains {"field": "domain_id", "msg": "showing token restrictions requires `admin` role."} if {
	token.foreign_token_restriction
	not grant.anywhere("admin")
}
