# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for signing a per-instance vendor data attestation JWT (SPIRE integration plan, Phase 2)
package identity.vendordata.create

import data.common.grant
import data.common.service_delegation

default allow := false

allow if {
	grant.anywhere("service")
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

violation contains {"field": "role", "msg": msg} if {
	not grant.anywhere("service")
	not input.credentials.is_admin
	msg := "signing a vendor data attestation JWT requires the service role."
}

violation contains service_delegation.refusal if service_delegation.delegated_service
