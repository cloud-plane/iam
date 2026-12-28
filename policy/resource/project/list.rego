# METADATA
# description: Policy for listing projects
package identity.resource.project.list

import data.common.identity_domain
import data.common.user_access_token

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

# `admin` reaches every domain. Not for a user's own OAuth2 access token, which
# stays within its bound target.
allow if {
	"admin" in input.credentials.roles
	not user_access_token.presented
}

allow if {
	"reader" in input.credentials.roles
	input.credentials.system == "all"
}

allow if {
	"reader" in input.credentials.roles
	identity_domain.domain_matches_domain_scope
}

violation contains {"field": "domain_id", "msg": "listing projects requires system admin or `reader` role with system scope or domain scope."} if {
	not input.credentials.is_admin
	not "reader" in input.credentials.roles
	identity_domain.domain_matches_domain_scope
}
