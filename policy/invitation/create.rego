# METADATA
# custom:
#   account_access: open
#   operation: write
# title: Create invitation
# description: Policy for inviting a person into a domain (ADR 0046 §5)
package identity.invitation.create

import data.common.invitation as inv
import data.common.service_delegation

default allow := false

allow if {
	inv.may_manage(object.get(input.target.invitation, "domain_id", null))
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
