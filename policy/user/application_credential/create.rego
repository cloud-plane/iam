# METADATA
# custom:
#   account_access: required
#   operation: write
# description: Policy for creating application credentials
package identity.user.application_credential.create

import data.common.service_delegation
import data.common.user_access_token

default allow := false

allow if {
	input.credentials.user_id == input.target.application_credential.user_id
	user_access_token.account_access
	service_delegation.write_access
}

violation contains {"field": "user_id", "msg": "creating application credentials for a different user is not allowed."} if {
	input.credentials.user_id != input.target.application_credential.user_id
}

violation contains service_delegation.refusal if service_delegation.delegated_service
