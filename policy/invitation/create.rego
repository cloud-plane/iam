# METADATA
# custom:
#   account_access: open
# title: Create invitation
# description: Policy for inviting a person into a domain (ADR 0046 §5)
package identity.invitation.create

import data.common.invitation as inv

default allow := false

allow if {
	inv.may_manage(object.get(input.target.invitation, "domain_id", null))
}
