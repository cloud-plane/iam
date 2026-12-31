# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for listing application credentials
package identity.user.application_credential.list

import data.common.grant

default allow := false

allow if input.credentials.is_admin

allow if {
	grant.system("reader")
}

allow if input.credentials.user_id == input.target.application_credential.user_id

violation contains {"field": "user_id", "msg": "listing application credentials requires a user_id."} if {
	not input.target.application_credential.user_id
}

violation contains {"field": "user_id", "msg": "listing application credentials of a different user is not allowed."} if {
	input.target.application_credential.user_id
	not input.credentials.is_admin
	not grant.system_any
	input.credentials.user_id != input.target.application_credential.user_id
}
