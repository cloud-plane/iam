# METADATA
# custom:
#   account_access: required
#   operation: write
# description: Policy for registering OAuth2 clients (relying parties, ADR 0026 §5)
package identity.oauth2.client.create

import data.common.client as client_common
import data.common.service_delegation
import data.common.user_access_token

# Create OAuth2Client (OAuth2ClientResourceCreate).
#
# input.target.domain_id:   string  Domain owning the registration (URL path).
# input.target.oauth2_client: object  OAuth2ClientCreate payload.
#
# input.existing is null.
#
# Rules (ADR 0026 §5, same tier structure as identity.api_key.create):
# client registration requires the `manager` role (DomainManager) scoped to
# the client's own domain, or `admin` (SystemAdmin). Registering a
# pre-authorized client always requires `admin`, regardless of domain, and
# so does registering a delegatable service (`spiffe_ids`, `delegation`,
# ADR 0036 §3).

default allow := false

allow if {
	"admin" in input.credentials.roles
	user_access_token.account_access
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	user_access_token.account_access
	service_delegation.write_access
}

allow if {
	client_common.own_client
	"manager" in input.credentials.roles
	not input.target.oauth2_client.pre_authorized
	not client_common.delegation_fields(input.target.oauth2_client)
	user_access_token.account_access
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": msg} if {
	client_common.foreign_client
	not "admin" in input.credentials.roles
	not input.credentials.is_admin
	msg := "registering an OAuth2 client for another domain requires `admin` role."
}

violation contains {"field": "role", "msg": msg} if {
	client_common.own_client
	not "admin" in input.credentials.roles
	not "manager" in input.credentials.roles
	msg := "registering an OAuth2 client requires `manager` role."
}

violation contains {"field": "pre_authorized", "msg": msg} if {
	input.target.oauth2_client.pre_authorized
	not "admin" in input.credentials.roles
	not input.credentials.is_admin
	msg := "registering a pre_authorized OAuth2 client requires `admin` role."
}

violation contains {"field": "delegation", "msg": msg} if {
	client_common.delegation_fields(input.target.oauth2_client)
	not "admin" in input.credentials.roles
	not input.credentials.is_admin
	msg := "registering a delegatable service client requires `admin` role."
}

violation contains service_delegation.refusal if service_delegation.delegated_service
