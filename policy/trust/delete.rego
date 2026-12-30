# METADATA
# custom:
#   account_access: required
#   operation: write
# title: Delete trust
# description: Policy for deleting a trust
package identity.trust.delete

import data.common.grant
import data.common.service_delegation
import data.common.trust as trust_common
import data.common.user_access_token

# Delete trust.
#
# The `input.existing.trust` is the stored trust object (Trust), see
# `identity/trust/show`.
#
# The `input.target` is null
#
# Only the trustor (or admin) may delete a trust -- the trustee has no
# authority to revoke a delegation it did not grant.
#
default allow := false

allow if {
	grant.anywhere("admin")
	user_access_token.account_access
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	user_access_token.account_access
	service_delegation.write_access
}

# METADATA
# description: "The trustor may delete a trust they created."
allow if {
	trust_common.is_trustor(input.existing.trust)
	user_access_token.account_access
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
