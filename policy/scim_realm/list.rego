# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for listing SCIM realms (ADR 0024 §2.A)
package identity.scim_realm.list

import data.common.grant
import data.common.identity_domain

# List SCIM realms.
#
# The `input.target.scim_realm` contains query parameters:
#   domain_id: string            Domain to list realms for.
#   enabled:   bool (optional)   Filter by enabled/disabled state.
#
# The `input.existing` is null
#
default allow := false

allow if {
	grant.anywhere("admin")
}

allow if {
	input.credentials.is_admin
}

allow if {
	identity_domain.holds_on_domain("manager")
}

violation contains {"field": "domain_id", "msg": "listing SCIM realms in a domain different to the domain scope requires `admin` role."} if {
	not grant.anywhere("admin")
	grant.anywhere("manager")
	not identity_domain.domain_matches_domain_scope
}

violation contains {"field": "domain_id", "msg": "listing SCIM realms requires a manager role with the domain scope."} if {
	not grant.anywhere("admin")
	not grant.anywhere("manager")
	identity_domain.domain_matches_domain_scope
}
