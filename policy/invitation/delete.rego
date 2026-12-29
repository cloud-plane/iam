# METADATA
# custom:
#   account_access: open
#   operation: write
# title: Revoke invitation
# description: Policy for revoking a pending invitation (ADR 0046 §4)
package identity.invitation.delete

import data.common.invitation as inv
import data.common.service_delegation

default allow := false

allow if {
	inv.may_manage(object.get(input.existing.invitation, "domain_id", null))
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
