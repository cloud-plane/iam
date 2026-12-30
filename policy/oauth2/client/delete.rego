# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for revoking (soft-deleting) OAuth2 clients (ADR 0026 §5)
package identity.oauth2.client.delete

import data.common.client as client_common
import data.common.grant
import data.common.service_delegation

# Soft-delete an OAuth2ClientResource (DELETE .../clients/{provider_id}).
#
# input.target is null.
# input.existing.oauth2_client is the stored resource to be revoked.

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
	client_common.own_client
	grant.anywhere("manager")
	not client_common.dpop_bound
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": msg} if {
	client_common.foreign_client
	not grant.anywhere("admin")
	not input.credentials.is_admin
	msg := "revoking an OAuth2 client in another domain requires `admin` role."
}

violation contains {"field": "role", "msg": msg} if {
	client_common.own_client
	not grant.anywhere("admin")
	not grant.anywhere("manager")
	msg := "revoking an OAuth2 client requires `manager` role."
}

violation contains {"field": "dpop_bound_access_tokens", "msg": msg} if {
	client_common.dpop_bound
	not grant.anywhere("admin")
	not input.credentials.is_admin
	msg := "revoking a DPoP-bound OAuth2 client requires `admin` role."
}

violation contains service_delegation.refusal if service_delegation.delegated_service
