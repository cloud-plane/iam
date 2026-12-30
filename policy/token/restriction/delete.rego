# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for deleting token restrictions
package identity.token.token_restriction.delete

import data.common.grant
import data.common.service_delegation
import data.common.token

# Delete token restriction.
#
# The `input.existing.restriction` is the stored restriction object:
#   domain_id:    string        domain ID
#   user_id:      string|null   user ID
#   role_ids:     [string]      list of role IDs
#
# The `input.target` is null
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

violation contains {"field": "domain_id", "msg": "deleting token restrictions in other domain requires `admin` role."} if {
	token.foreign_token_restriction
	not grant.anywhere("admin")
}

violation contains service_delegation.refusal if service_delegation.delegated_service
