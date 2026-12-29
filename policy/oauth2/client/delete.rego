# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for revoking (soft-deleting) OAuth2 clients (ADR 0026 §5)
package identity.oauth2.client.delete

import data.common.client as client_common
import data.common.service_delegation

# Soft-delete an OAuth2ClientResource (DELETE .../clients/{provider_id}).
#
# input.target is null.
# input.existing.oauth2_client is the stored resource to be revoked.

default allow := false

allow if {
	"admin" in input.credentials.roles
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

allow if {
	client_common.own_client
	"manager" in input.credentials.roles
	not client_common.dpop_bound
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": msg} if {
	client_common.foreign_client
	not "admin" in input.credentials.roles
	not input.credentials.is_admin
	msg := "revoking an OAuth2 client in another domain requires `admin` role."
}

violation contains {"field": "role", "msg": msg} if {
	client_common.own_client
	not "admin" in input.credentials.roles
	not "manager" in input.credentials.roles
	msg := "revoking an OAuth2 client requires `manager` role."
}

violation contains {"field": "dpop_bound_access_tokens", "msg": msg} if {
	client_common.dpop_bound
	not "admin" in input.credentials.roles
	not input.credentials.is_admin
	msg := "revoking a DPoP-bound OAuth2 client requires `admin` role."
}

violation contains service_delegation.refusal if service_delegation.delegated_service
