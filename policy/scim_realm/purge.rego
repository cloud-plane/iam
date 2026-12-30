# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for the operator-triggered erasure-request purge of a
#   single SCIM-provisioned resource, bypassing the janitor's configured
#   retention window (ADR 0024 §6.C, last paragraph).
package identity.scim_realm.purge

import data.common.grant
import data.common.identity_domain
import data.common.service_delegation

# Purge a single already-deprovisioned SCIM resource owned by a realm.
#
# The `input.existing.scim_realm` is the realm that owns the target
# resource -- the same authorization boundary as `identity/scim_realm/disable`,
# since purging a realm's resource is at least as sensitive as disabling the
# realm itself.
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

violation contains {"field": "domain_id", "msg": "purging a SCIM resource in a domain different to the domain scope requires `admin` role."} if {
	not grant.anywhere("admin")
	grant.anywhere("manager")
	input.existing.scim_realm.domain_id != input.credentials.domain_id
}

violation contains {"field": "domain_id", "msg": "purging a SCIM resource requires a manager role with the domain scope."} if {
	not grant.anywhere("admin")
	not grant.anywhere("manager")
	identity_domain.domain_matches_domain_scope
}

violation contains service_delegation.refusal if service_delegation.delegated_service
