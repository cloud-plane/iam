# METADATA
# custom:
#   account_access: open
#   operation: write
# title: Create endpoint group
# description: Policy for creating an endpoint group
package identity.endpoint_group.create

import data.common.grant
import data.common.service_delegation

# Create endpoint group.
#
# The `input.target.endpoint_group` is the new endpoint group (EndpointGroupCreate): name, description, filters.
#
# The `input.existing` is null
#
# Python keystone: `identity:create_endpoint_group`.
default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	grant.anywhere("admin")
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
