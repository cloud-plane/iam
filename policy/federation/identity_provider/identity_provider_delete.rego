# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for deleting identity providers
package identity.federation.identity_provider.delete

import data.common.federation as common_federation
import data.common.grant
import data.common.service_delegation

# Delete identity provider.
#
# The `input.target.identity_provider` is the stored IDP object (IdentityProvider):
#   domain_id:    string        Domain ID
#   id:           string        IDP ID
#
# The `input.existing` is null
#
default allow := false

allow if {
	grant.anywhere("admin")
	service_delegation.write_access
}

allow if {
	common_federation.own_idp
	grant.anywhere("manager")
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": "deleting the global identity provider requires `admin` role."} if {
	common_federation.global_idp
	not grant.anywhere("admin")
}

violation contains {"field": "role", "msg": "deleting the identity provider owned by the other domain requires `admin` role."} if {
	common_federation.foreign_idp
	not grant.anywhere("admin")
}

violation contains {"field": "role", "msg": "deleting the identity provider requires `manager` role."} if {
	common_federation.own_idp
	not grant.anywhere("manager")
}

violation contains service_delegation.refusal if service_delegation.delegated_service
