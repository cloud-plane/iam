# METADATA
# custom:
#   account_access: required
#   operation: write
# description: Policy for finishing passkey registration
package identity.user.passkey.register.finish

import data.common.grant
import data.common.revocation as revocation_common
import data.common.service_delegation
import data.common.user_access_token

# Finish registering a passkey for the user
#
# A passkey signs in as its owner, so only the user itself or an admin may
# register one.
#
# The `input.target` is the user object (User).
#
# The `input.target.id` is the user ID:
#   id:           string        user ID
#
# The `input.existing` is null
#
default allow := false

allow if {
	revocation_common.fresh
	grant.global("admin")
	user_access_token.account_access
	service_delegation.write_access
}

allow if {
	revocation_common.fresh
	input.credentials.user_id == input.target.id
	user_access_token.account_access
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
