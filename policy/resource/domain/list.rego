# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for listing domains
package identity.resource.domain.list

import data.common.grant

# List domains.
#
# The `input.target.domain` contains query parameters (DomainListParameters):
#   ids:  string (optional)  Filter domains by ID.
#   name: string (optional)  Filter domains by name.
#
# The `input.existing` is null
#
default allow := false

allow if {
	grant.anywhere("admin")
}

allow if {
	input.credentials.is_admin
}

allow if {
	grant.system("reader")
}

violation contains {"field": "", "msg": "listing domains requires `reader` role with system scope."} if {
	not input.credentials.is_admin
}
