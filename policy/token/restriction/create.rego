# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for creating token restrictions
package identity.token.token_restriction.create

import data.common.grant
import data.common.service_delegation
import data.common.token

# Create token restriction.
#
# The `input.target.restriction` is the new restriction object (TokenRestrictionCreate):
#   allow_renew:    bool            Allow token renew.
#   allow_rescope:  bool            Allow token rescope.
#   domain_id:      string          Domain ID the token restriction belongs to.
#   project_id:     string (optional) Project ID that the token must be bound to.
#   user_id:        string (optional) User ID that the token must be bound to.
#   roles:          array            Bound token roles.
#
# The `input.existing` is null
#
default allow := false

allow if {
	grant.global("admin")
	service_delegation.write_access
}

allow if {
	grant.domain("manager", input.target.restriction.domain_id)
	service_delegation.write_access
}

allow if {
	# Names no place: without a scope only a system role counts.
	grant.anywhere("member")
	input.target.restriction.user_id != null
	input.credentials.user_id == input.target.restriction.user_id
	token.restriction_in_users_domain
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": "creating token restrictions in other domain requires `admin` role."} if {
	token.foreign_token_restriction
	not grant.global("admin")
}

violation contains service_delegation.refusal if service_delegation.delegated_service
