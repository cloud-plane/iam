# METADATA
# title: Accept invitation
# description: Policy for accepting an invitation with its token (ADR 0046 §4)
package identity.invitation.accept

import data.common.invitation as inv

default allow := false

# Any authenticated, non-delegated user. The provider decides the rest: the
# login must be fresh and interactive, and the user must match the invitee.
allow if {
	inv.not_delegated
}
