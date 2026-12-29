# METADATA
# custom:
#   account_access: open
#   operation: read
# title: Show invitation
# description: Policy for reading an invitation (ADR 0046 §3a)
package identity.invitation.show

import data.common.invitation as inv

default allow := false

allow if {
	inv.may_manage(object.get(input.existing.invitation, "domain_id", null))
}
