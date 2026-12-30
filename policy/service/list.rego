# METADATA
# custom:
#   account_access: open
#   operation: read
# title: List services
# description: Policy for listing catalog services
package identity.service.list

import data.common.operation

# List services.
#
# The `input.target.service` contains query parameters (ServiceListParameters):
#   name:  string (optional)  Filters the response by a service name.
#   type:  string (optional)  Filters the response by a service type.
#
# The `input.existing` is null
#
default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	operation.holds_action("identity:service:list", {})
}

allow if {
	input.credentials.is_admin
}
