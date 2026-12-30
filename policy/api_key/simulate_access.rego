# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for the API Key dry-run auditing endpoint (ADR 0021 §5.E)
package identity.api_key.simulate_access

import data.common.api_key as api_key_common
import data.common.grant
import data.common.service_delegation

# Simulate access for an ApiClientResource (POST /v4/api-keys/simulate-access).
#
# input.target is null.
# input.existing.api_key is the stored ApiClientResource resolved server-side
# from the `client_id` given in the request body (kept out of the URL/query
# string to avoid leaking it into proxy access logs, per ADR 0021 §5.E).
#
# This performs a mock authentication pass and returns the key's fully
# resolved authorization topology, so it holds to the same bar as the other
# admin actions: `manager` scoped to the key's own domain, or `admin`.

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
	msg := "simulating access for an API key in another domain requires `admin` role."
}

violation contains {"field": "role", "msg": msg} if {
	api_key_common.own_key
	not grant.anywhere("admin")
	not grant.anywhere("manager")
	msg := "simulating access for an API key requires `manager` role."
}

violation contains service_delegation.refusal if service_delegation.delegated_service
