# METADATA
# custom:
#   account_access: open
# title: Revoke invitation
# description: Policy for revoking a pending invitation (ADR 0046 §4)
package identity.invitation.delete

import data.common.invitation as inv

default allow := false

allow if {
	inv.may_manage(object.get(input.existing.invitation, "domain_id", null))
}
