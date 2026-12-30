# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for revoking authentication tokens
package identity.auth.token.revoke

import data.common.grant
import data.common.identity_token
import data.common.service_delegation

# Revoke authentication tokens.
#
# The `input.existing.token` is the stored token object (Token):
#   audit_ids:    array              A list of one or two audit IDs.
#   methods:      array              The authentication methods.
#   expires_at:   datetime           The date and time when the token expires.
#   issued_at:    datetime           The date and time when the token was issued.
#   user:         object             A user object.
#   domain:       object (optional)  A domain object.
#   project:      object (optional)  A project object.
#   trust:        object (optional)  A trust object.
#   roles:        array (optional)   A list of role objects.
#   system:       object (optional)  A system object.
#   catalog:      object (optional)  A catalog object.
#
# The `input.target` is null
#
default allow := false

allow if {
	grant.anywhere("admin")
	service_delegation.write_access
}

# METADATA
# description: Token owner can revoke own token
allow if {
	identity_token.token_subject
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
