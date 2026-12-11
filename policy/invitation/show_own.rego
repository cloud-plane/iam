# METADATA
# title: Show own invitation
# description: Per-item check of the invitee-side list (ADR 0046 §3a)
package identity.invitation.show_own

import data.common.invitation as inv

default allow := false

# Only an invitation that names the caller as the invitee.
allow if {
	inv.not_delegated
	input.existing.invitation.invitee.type == "user"
	input.existing.invitation.invitee.user.user_id == input.credentials.user_id
}
