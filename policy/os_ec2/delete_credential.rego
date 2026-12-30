# METADATA
# custom:
#   account_access: open
#   operation: write
# title: Delete OS-EC2 credential
# description: Policy for deleting a user's EC2 credential by plaintext access key (OS-EC2 legacy API)
package identity.os_ec2.delete_credential

import data.common.grant
import data.common.service_delegation

# Delete an OS-EC2 credential.
#
# `input.target` is null.
# `input.existing = {"user_id": <path user_id>, "credential": <Ec2Credential or null>}`.
#
default allow := false

allow if {
	grant.anywhere("admin")
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

# METADATA
# description: "A user may delete their own EC2 credential."
allow if {
	input.existing.user_id == input.credentials.user_id
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
