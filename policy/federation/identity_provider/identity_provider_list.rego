# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for listing identity providers
package identity.federation.identity_provider.list

import data.common.federation as common_federation
import data.common.grant
import data.common.list_filters

# List identity providers
#
# The `input.target.identity_provider` contains query parameters (IdentityProviderListParameters):
#   name:       string (optional)  Filters the response by IDP name.
#   domain_id:  string (optional)  Filters the response by a domain ID.
#   limit:      integer (optional) Limit number of entries.
#   marker:     string (optional)  Page marker.
#
# The `input.existing` is null
#
default allow := false

filters := list_filters.own_domain("identity_provider")

allow if {
	common_federation.own_idp
	grant.anywhere("reader")
}

allow if {
	common_federation.global_idp
	grant.anywhere("reader")
}

allow if {
	grant.anywhere("admin")
}

violation contains {"field": "domain_id", "msg": "listing federated identity providers owned by other domain requires `admin` role."} if {
	common_federation.foreign_idp
	not grant.anywhere("admin")
}

violation contains {"field": "role", "msg": "listing federated identity providers owned by the domain requires `reader` role."} if {
	common_federation.own_idp
	not grant.anywhere("reader")
}

violation contains {"field": "role", "msg": "listing global federated identity providers requires `reader` role."} if {
	common_federation.global_idp
	not grant.anywhere("reader")
}
