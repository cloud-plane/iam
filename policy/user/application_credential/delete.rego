# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for deleting application credentials
package identity.user.application_credential.delete

import data.common.application_credential as appcred_common
import data.common.service_delegation

default allow := false

allow if {
	input.credentials.is_admin
	service_delegation.write_access
	appcred_common.may_manage
}

allow if {
	input.credentials.user_id == input.existing.application_credential.user_id
	service_delegation.write_access
	appcred_common.may_manage
}

violation contains {"field": "user_id", "msg": "deleting application credentials of a different user is not allowed."} if {
	not input.credentials.is_admin
	input.credentials.user_id != input.existing.application_credential.user_id
}

violation contains {"field": "credentials", "msg": "a restricted application credential or a delegated token cannot manage application credentials."} if {
	not appcred_common.may_manage
}

violation contains service_delegation.refusal if service_delegation.delegated_service
