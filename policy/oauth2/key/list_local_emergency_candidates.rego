# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for listing node-local quorum-bypass emergency signing key candidates (ADR 0028 §6)
package identity.oauth2.key.list_local_emergency_candidates

import data.common.grant
import data.common.service_delegation

# List local emergency candidates on the responding node (GET
# .../local-emergency-candidates), so an operator can see any
# LOCAL_EMERGENCY_CONFLICT before choosing which rotation_id to reconcile.
# SystemAdmin only, same posture as rotate_signing_key.

default allow := false

allow if {
	grant.anywhere("admin")
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

violation contains {"field": "role", "msg": msg} if {
	not grant.anywhere("admin")
	not input.credentials.is_admin
	msg := "listing node-local emergency signing key candidates requires SystemAdmin."
}

violation contains service_delegation.refusal if service_delegation.delegated_service
