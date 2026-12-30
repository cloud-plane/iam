# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for provisioning a SCIM group (ADR 0024 §3, §8)
package identity.scim.group.create

import data.common.grant
import data.common.identity_domain
import data.common.service_delegation

# Create a new SCIM-provisioned group.
#
# The `input.target.group` carries at least:
#   domain_id: string  Domain the realm is scoped to.
#
# The `input.existing` is null.
#
# The Realm Activation Gate (ADR 0024 §2.B) and the domain-only scope
# restriction (§2.C) are already enforced by the `ScimRealmAuth` extractor
# before this policy runs. This check additionally requires the realm's
# ephemeral identity to carry the `scim_provisioner` role. Since SCIM
# resource CRUD is invoked exclusively via API-key ingress (ADR 0021),
# `manager`/`admin`/`scim_provisioner` here are never backed by a real
# RoleAssignment -- API keys carry no Role at all. Each is simply a string
# an operator configures the realm's own MappingRuleSet (ADR 0020 UME) to
# emit as `Authorization::Domain{roles}` at request time (ADR 0024 §8).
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

allow if {
	identity_domain.holds_on_domain("scim_provisioner")
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": "provisioning a SCIM group in a domain different to the domain scope requires `admin` role."} if {
	not grant.anywhere("admin")
	not identity_domain.domain_matches_domain_scope
}

violation contains {"field": "roles", "msg": "provisioning a SCIM group requires a scim_provisioner or manager role with the domain scope."} if {
	not grant.anywhere("admin")
	not grant.anywhere("manager")
	not grant.anywhere("scim_provisioner")
	identity_domain.domain_matches_domain_scope
}

violation contains service_delegation.refusal if service_delegation.delegated_service
