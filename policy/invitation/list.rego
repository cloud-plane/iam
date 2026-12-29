# METADATA
# custom:
#   account_access: open
#   operation: read
# title: List invitations
# description: Policy for listing the invitations of a domain (ADR 0046 §3a)
package identity.invitation.list

import data.common.invitation as inv

default allow := false

allow if {
	inv.may_manage(object.get(input.target.invitation, "domain_id", null))
}
