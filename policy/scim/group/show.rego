# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for showing a SCIM-provisioned group (ADR 0024 §3, §8)
package identity.scim.group.show

import data.common.grant
import data.common.identity_domain

# Show a single SCIM-provisioned group.
#
# The `input.existing.group` is the stored `Group`.
#
# The Ownership Fencing Algorithm (ADR 0024 §3.C) has already run in the
# handler before this policy is evaluated — this is a second, independent
# authorization check, not a substitute for it (§8).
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

violation contains {"field": "domain_id", "msg": "showing a SCIM group in a domain different to the domain scope requires `admin` role."} if {
	not grant.anywhere("admin")
	not identity_domain.domain_matches_domain_scope
}

violation contains {"field": "roles", "msg": "showing a SCIM group requires a scim_provisioner or manager role with the domain scope."} if {
	not grant.anywhere("admin")
	not grant.anywhere("manager")
	not grant.anywhere("scim_provisioner")
	identity_domain.domain_matches_domain_scope
}
