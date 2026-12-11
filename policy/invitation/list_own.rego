# METADATA
# title: List own invitations
# description: Policy for listing the invitations addressed to the caller (ADR 0046 §3a)
package identity.invitation.list_own

import data.common.invitation as inv

default allow := false

# Any authenticated, non-delegated user. The provider decides the rest: the
# login must be fresh and interactive, and the user must match the invitee.
allow if {
	inv.not_delegated
}
