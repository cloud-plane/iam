# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for listing API Keys (SCIM ingress machine identities, ADR 0021)
package identity.api_key.list

import data.common.api_key as api_key_common
import data.common.grant

# List ApiClientResources (ApiClientResourceListParameters).
#
# input.target.api_key fields:
#   domain_id:    string            Domain to list keys for (mandatory filter).
#   provider_id:  string (optional) Restrict to keys bound to this provider_id.
#   enabled:      bool (optional)   Restrict to enabled/disabled keys.
#
# input.existing is null.
#
# Rules (ADR 0021 §5.A): unlike `identity.user.list`, there is no `reader`
# carve-out -- listing API keys exposes metadata about machine-identity
# credentials and requires the same `manager`/`admin` bar as create/update/revoke.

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
	msg := "listing API keys for another domain requires `admin` role."
}

violation contains {"field": "role", "msg": msg} if {
	api_key_common.own_key
	not grant.anywhere("admin")
	not grant.anywhere("manager")
	msg := "listing API keys requires `manager` role."
}
