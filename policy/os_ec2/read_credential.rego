# METADATA
# custom:
#   account_access: required
#   operation: write
# title: Read OS-EC2 credential
# description: Policy for listing/showing a user's EC2 credentials (OS-EC2 legacy API)
package identity.os_ec2.read_credential

import data.common.grant
import data.common.service_delegation
import data.common.user_access_token

# Read (list or show) OS-EC2 credentials.
#
# List passes `input.target = {"user_id": <path user_id>}` and
# `input.existing = null`.
#
# Show passes `input.target = null` and
# `input.existing = {"user_id": <path user_id>, "credential": <Ec2Credential or null>}`.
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
# description: "A user may list their own EC2 credentials (list request)."
allow if {
	input.target.user_id == input.credentials.user_id
	user_access_token.account_access
	service_delegation.write_access
}

# METADATA
# description: "A user may read their own EC2 credential (show request)."
allow if {
	input.existing.user_id == input.credentials.user_id
	user_access_token.account_access
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
