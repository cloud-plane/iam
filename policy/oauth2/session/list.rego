# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for listing the OAuth2 sessions of a user (ADR 0026 §9)
package identity.oauth2.session.list

import data.common.grant

# List the refresh token families of a user
# (GET /v4/oauth2/{domain_id}/sessions).
#
# input.target.domain_id: string  Domain of the sessions (URL path).
# input.target.user_id: string  User whose sessions are listed.
#
# input.existing is null.
#
# A system admin may list in any domain; a domain `manager` only in the
# domain the token is scoped to.

default allow := false

allow if {
	grant.anywhere("admin")
}

allow if {
	input.credentials.is_admin
}

allow if {
	input.target.domain_id == input.credentials.domain_id
	grant.anywhere("manager")
}

violation contains {"field": "domain_id", "msg": msg} if {
	input.target.domain_id != input.credentials.domain_id
	not grant.anywhere("admin")
	not input.credentials.is_admin
	msg := "listing OAuth2 sessions in another domain requires `admin` role."
}

violation contains {"field": "role", "msg": msg} if {
	input.target.domain_id == input.credentials.domain_id
	not grant.anywhere("admin")
	not grant.anywhere("manager")
	msg := "listing OAuth2 sessions requires `manager` role."
}
