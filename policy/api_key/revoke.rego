# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for the API Key emergency revocation path (ADR 0021 §5.C)
package identity.api_key.revoke

import data.common.api_key as api_key_common
import data.common.grant
import data.common.service_delegation

# Revoke ApiClientResource (POST /v4/api-keys/{client_id}/revoke).
#
# input.target is null.
# input.existing.api_key is the stored ApiClientResource to be revoked.
#
# Revocation is the incident-response path (disable + tombstone, no hard
# delete) and holds to the same bar as create/update: `manager` scoped to
# the key's own domain, or `admin`.

default allow := false

allow if {
	grant.anywhere("admin")
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

allow if {
	api_key_common.own_key
	grant.anywhere("manager")
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": msg} if {
	api_key_common.foreign_key
	not grant.anywhere("admin")
	not input.credentials.is_admin
	msg := "revoking an API key in another domain requires `admin` role."
}

violation contains {"field": "role", "msg": msg} if {
	api_key_common.own_key
	not grant.anywhere("admin")
	not grant.anywhere("manager")
	msg := "revoking an API key requires `manager` role."
}

violation contains service_delegation.refusal if service_delegation.delegated_service
