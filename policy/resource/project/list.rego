# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for listing projects
package identity.resource.project.list

import data.common.grant
import data.common.identity_domain

# List projects.
#
# The `input.target.project` contains query parameters (ProjectListParameters):
#   domain_id: string (optional)  Filter projects by domain ID.
#   ids:       string (optional)  Filter projects by ID.
#   name:      string (optional)  Filter projects by name.
#   tags, tags-any, not-tags, not-tags-any: string (optional)
#              Comma-separated tag filters.
#
# The `input.existing` is null
#
default allow := false

allow if {
	input.credentials.is_admin
}

allow if {
	grant.anywhere("admin")
}

allow if {
	grant.system("reader")
}

allow if {
	grant.domain("reader", input.target.project.domain_id)
}

violation contains {"field": "domain_id", "msg": "listing projects requires system admin or `reader` role with system scope or domain scope."} if {
	not input.credentials.is_admin
	not grant.anywhere("reader")
	identity_domain.domain_matches_domain_scope
}
