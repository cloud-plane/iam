# METADATA
# custom:
#   account_access: required
#   operation: write
# description: Policy for finishing passkey registration
package identity.user.passkey.register.finish

import data.common.grant
import data.common.service_delegation
import data.common.user_access_token

# Finish registering a passkey for the user
#
# The `input.target.user` is the user object (User):
#   domain_id:    string        domain ID
#
# The `input.target.id` is the user ID:
#   id:           string        user ID
#
# The `input.existing` is null
#
default allow := false

allow if {
	grant.anywhere("admin")
	user_access_token.account_access
	service_delegation.write_access
}

allow if {
	grant.anywhere("manager")
	input.credentials.domain_id == input.target.user.domain_id
	user_access_token.account_access
	service_delegation.write_access
}

allow if {
	input.credentials.user_id == input.target.id
	user_access_token.account_access
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
