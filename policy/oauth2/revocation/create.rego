# METADATA
# custom:
#   account_access: required
#   operation: write
# description: Policy for bulk OAuth2 session revocation (ADR 0026 §9)
package identity.oauth2.revocation.create

import data.common.grant
import data.common.service_delegation
import data.common.user_access_token

# Revoke refresh token families of a user, a client or a whole domain
# (POST /v4/oauth2/{domain_id}/revocations).
#
# input.target.domain_id: string  Domain the revocation applies to (URL path).
# input.target.revocation: object  Request body.
#
# input.existing is null.
#
# A system admin may revoke in any domain; a domain `manager` only in the
# domain the token is scoped to.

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

allow if {
	input.target.domain_id == input.credentials.domain_id
	grant.anywhere("manager")
	user_access_token.account_access
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": msg} if {
	input.target.domain_id != input.credentials.domain_id
	not grant.anywhere("admin")
	not input.credentials.is_admin
	msg := "revoking OAuth2 sessions in another domain requires `admin` role."
}

violation contains {"field": "role", "msg": msg} if {
	input.target.domain_id == input.credentials.domain_id
	not grant.anywhere("admin")
	not grant.anywhere("manager")
	msg := "revoking OAuth2 sessions requires `manager` role."
}

violation contains service_delegation.refusal if service_delegation.delegated_service
