# METADATA
# custom:
#   account_access: open
#   operation: write
# title: Get limit enforcement model
# description: Policy for the discovery of the limit enforcement model
package identity.limit.model

import data.common.service_delegation

# Get the limit enforcement model.
#
# The `input.target` and `input.existing` are null.
#
# The model is not tenant specific, therefore any caller holding a system,
# domain or project scoped token may read it.
#
default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	"admin" in input.credentials.roles
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

# METADATA
# description: "Any caller holding a system, domain or project scoped token is allowed."
allow if {
	input.credentials.system != null
	service_delegation.write_access
}

allow if {
	input.credentials.domain_id != null
	service_delegation.write_access
}

allow if {
	input.credentials.project_id != null
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
