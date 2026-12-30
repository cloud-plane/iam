# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for updating token restrictions
package identity.token.token_restriction.update

import data.common.grant
import data.common.service_delegation
import data.common.token

# Update token restriction.
#
# The `input.target.restriction` is the update patch (TokenRestrictionUpdate):
#   allow_renew:    bool (optional)  Allow token renew.
#   allow_rescope:  bool (optional)  Allow token rescope.
#   project_id:     string (optional) Project ID that the token must be bound to.
#   user_id:        string (optional) User ID that the token must be bound to.
#   roles:          array (optional)  Bound token roles.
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
default allow := false

allow if {
	grant.anywhere("admin")
	service_delegation.write_access
}

allow if {
	grant.anywhere("manager")
	token.own_token_restriction
	service_delegation.write_access
}

allow if {
	grant.anywhere("member")
	input.existing.restriction.user_id != null
	input.credentials.user_id == input.existing.restriction.user_id
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": "updating token restrictions in other domain requires `admin` role."} if {
	token.foreign_token_restriction
	not grant.anywhere("admin")
}

violation contains service_delegation.refusal if service_delegation.delegated_service
