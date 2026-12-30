# METADATA
# custom:
#   account_access: required
#   operation: write
# description: Policy for updating API Keys (SCIM ingress machine identities, ADR 0021)
package identity.api_key.update

import data.common.api_key as api_key_common
import data.common.grant
import data.common.service_delegation
import data.common.user_access_token

# Update ApiClientResource (PUT /v4/api-keys/{client_id}, ApiClientResourceUpdate).
#
# input.target.api_key is the update patch:
#   allowed_ips:  array or null (optional)  New CIDR allowlist, or null to clear.
#   description:  string or null (optional) New description, or null to clear.
#   enabled:      bool (optional)           New enabled state.
#
# input.existing.api_key is the stored ApiClientResource, which carries
# domain_id -- the patch itself does not.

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
	api_key_common.own_key
	grant.anywhere("manager")
	user_access_token.account_access
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": msg} if {
	api_key_common.foreign_key
	not grant.anywhere("admin")
	not input.credentials.is_admin
	msg := "updating an API key in another domain requires `admin` role."
}

violation contains {"field": "role", "msg": msg} if {
	api_key_common.own_key
	not grant.anywhere("admin")
	not grant.anywhere("manager")
	msg := "updating an API key requires `manager` role."
}

violation contains service_delegation.refusal if service_delegation.delegated_service
