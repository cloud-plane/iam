# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for viewing a single API Key's metadata (ADR 0021)
package identity.api_key.show

import data.common.api_key as api_key_common
import data.common.grant

# Show a single ApiClientResource (GET /v4/api-keys/{client_id}).
#
# input.target is null.
# input.existing.api_key is the stored ApiClientResource.
#
# Not explicitly enumerated in ADR 0021 §5.A, but held to the same bar as
# `identity.api_key.list` for consistency: no `reader` carve-out, since the
# response describes a machine-identity credential's configuration.

default allow := false

allow if {
	grant.anywhere("admin")
}

allow if {
	input.credentials.is_admin
}

allow if {
	api_key_common.own_key
	grant.anywhere("manager")
}

violation contains {"field": "domain_id", "msg": msg} if {
	api_key_common.foreign_key
	not grant.anywhere("admin")
	not input.credentials.is_admin
	msg := "showing an API key in another domain requires `admin` role."
}

violation contains {"field": "role", "msg": msg} if {
	api_key_common.own_key
	not grant.anywhere("admin")
	not grant.anywhere("manager")
	msg := "showing an API key requires `manager` role."
}
