# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for listing SCIM-provisioned groups (ADR 0024 §3, §8)
package identity.scim.group.list

import data.common.grant
import data.common.identity_domain

# List SCIM-provisioned groups owned by the realm.
#
# The `input.target.group` carries at least:
#   domain_id: string  Domain the realm is scoped to.
#
# The `input.existing` is null.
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

allow if {
	identity_domain.holds_on_domain("scim_provisioner")
}

violation contains {"field": "domain_id", "msg": "listing SCIM groups in a domain different to the domain scope requires `admin` role."} if {
	not grant.anywhere("admin")
	not identity_domain.domain_matches_domain_scope
}

violation contains {"field": "roles", "msg": "listing SCIM groups requires a scim_provisioner or manager role with the domain scope."} if {
	not grant.anywhere("admin")
	not grant.anywhere("manager")
	not grant.anywhere("scim_provisioner")
	identity_domain.domain_matches_domain_scope
}
