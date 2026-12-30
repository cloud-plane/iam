# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for reconciling a node-local quorum-bypass emergency signing key rotation (ADR 0028 §6)
package identity.oauth2.key.reconcile_local_emergency_key

import data.common.grant
import data.common.service_delegation

# Reconcile a `--local-quorum-bypass` candidate into Raft-replicated state
# (POST .../reconcile-local-emergency-key). SystemAdmin only, same posture as
# rotate_signing_key/confirm_rotate_signing_key -- the dual-control
# "confirmer != initiator" check itself is enforced by the provider layer
# (it needs the stored initiator identity, which is not policy input), not
# by this policy.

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
	msg := "reconciling a node-local emergency signing key rotation requires SystemAdmin."
}

violation contains service_delegation.refusal if service_delegation.delegated_service
