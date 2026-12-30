# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for updating a SCIM realm, including the enable/disable
#   toggle (ADR 0024 §2.B, the Realm Activation Gate)
package identity.scim_realm.disable

import data.common.grant
import data.common.identity_domain
import data.common.service_delegation

# Update (including enable/disable) a SCIM realm.
#
# The `input.target.scim_realm` is the update patch (ScimRealmUpdate):
#   display_name: string (optional)  New display name.
#   enabled:      bool (optional)    Enable/disable toggle.
#
# The `input.existing.scim_realm` is the stored realm object.
#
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
	identity_domain.holds_on_domain("manager")
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": "updating a SCIM realm in a domain different to the domain scope requires `admin` role."} if {
	not grant.anywhere("admin")
	grant.anywhere("manager")
	input.existing.scim_realm.domain_id != input.credentials.domain_id
}

violation contains {"field": "domain_id", "msg": "updating a SCIM realm requires a manager role with the domain scope."} if {
	not grant.anywhere("admin")
	not grant.anywhere("manager")
	identity_domain.domain_matches_domain_scope
}

violation contains service_delegation.refusal if service_delegation.delegated_service
