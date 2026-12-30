# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for viewing a single OAuth2 client's metadata (ADR 0026 §5)
package identity.oauth2.client.show

import data.common.client as client_common
import data.common.grant

# Show a single OAuth2ClientResource (GET .../clients/{provider_id}).
#
# input.target is null.
# input.existing.oauth2_client is the stored resource (never carries
# client_secret_hash).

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
	msg := "showing an OAuth2 client in another domain requires `admin` role."
}

violation contains {"field": "role", "msg": msg} if {
	client_common.own_client
	not grant.anywhere("admin")
	not grant.anywhere("manager")
	msg := "showing an OAuth2 client requires `manager` role."
}
