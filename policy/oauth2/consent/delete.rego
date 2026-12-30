# METADATA
# custom:
#   account_access: required
#   operation: write
# title: Delete OAuth2 consent
# description: Policy for withdrawing a user's consent for an OAuth2 client (ADR 0026)
package identity.oauth2.consent.delete

import data.common.grant
import data.common.service_delegation
import data.common.user_access_token

# Withdraw the remembered consent of a user for a client. The handler also
# revokes the user's refresh token families of that client.
#
# input.target.user_id:   string  The user whose consent is withdrawn (URL path).
# input.target.client_id: string  The client (URL path).
# input.existing is null.
#
# A user may withdraw their own consent, but not through a delegation: the
# decision is keyed on the authentication chain (`is_delegated`), never on
# the token scope.

default allow := false

allow if {
	grant.anywhere("admin")
	user_access_token.account_access
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	user_access_token.account_access
	service_delegation.write_access
}

# METADATA
# description: "A user may withdraw their own consent, but not through a delegation."
allow if {
	input.target.user_id == input.credentials.user_id
	not input.credentials.is_delegated
	user_access_token.account_access
	service_delegation.write_access
}

violation contains {"field": "user_id", "msg": msg} if {
	not allow
	msg := "withdrawing an OAuth2 consent requires being the user themselves (without a delegation) or the `admin` role."
}

violation contains service_delegation.refusal if service_delegation.delegated_service
