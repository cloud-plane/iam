# METADATA
# custom:
#   account_access: open
#   operation: read
# title: List registered limits
# description: Policy for listing registered limits
package identity.registered_limit.list

import data.common.grant

# List registered limits.
#
# The `input.target.registered_limit` contains query parameters
# (RegisteredLimitListParameters):
#   service_id:     string (optional)  Filters the response by a service ID.
#   region_id:      string (optional)  Filters the response by a region ID.
#   resource_name:  string (optional)  Filters the response by a resource name.
#
# The `input.existing` is null
#
# Registered limits are not tenant specific, therefore any authenticated and
# scoped caller may read them. Every item is re-checked with the
# `identity/registered_limit/show` policy.
#

default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	grant.anywhere("admin")
}

allow if {
	input.credentials.is_admin
}

# METADATA
# description: "Any caller holding a system, domain or project scoped token is allowed."
allow if {
	grant.system_any
}

allow if {
	input.credentials.domain_id != null
}

allow if {
	input.credentials.project_id != null
}
