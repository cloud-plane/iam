# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for listing OAuth2 clients (relying parties, ADR 0026 §5)
package identity.oauth2.client.list

import data.common.client as client_common
import data.common.grant

# List OAuth2ClientResources.
#
# input.target.domain_id: string  Domain to list clients for (URL path).
# input.existing is null.

default allow := false

allow if {
	grant.anywhere("admin")
}

allow if {
	input.credentials.is_admin
}

allow if {
	client_common.own_client
	grant.anywhere("manager")
}

violation contains {"field": "domain_id", "msg": msg} if {
	client_common.foreign_client
	not grant.anywhere("admin")
	not input.credentials.is_admin
	msg := "listing OAuth2 clients for another domain requires `admin` role."
}

violation contains {"field": "role", "msg": msg} if {
	client_common.own_client
	not grant.anywhere("admin")
	not grant.anywhere("manager")
	msg := "listing OAuth2 clients requires `manager` role."
}
