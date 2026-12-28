# METADATA
# description: Policy for showing project details
package identity.resource.project.show

import data.common.identity_domain
import data.common.tag as tag
import data.common.user_access_token

# Show a project.
#
# The `input.target` is null.
# The `input.existing.project` is the stored resource object (Project):
#   description:  string (optional)  The project description.
#   domain_id:    string            The ID of the domain for the project.
#   enabled:      bool              Whether the project is enabled.
#   id:           string            The project ID.
#   name:         string            The project name.
#   is_domain:    bool              Whether the project also acts as a domain.
#   parent_id:    string (optional)  The ID of the parent project.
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

# A caller scoped to the project itself may show it, as in python-keystone
# (`project_id:%(target.project.id)s`). A delegated caller must match the
# delegation's own project.
allow if {
	tag.is_own_project
}

violation contains {"field": "domain_id", "msg": "showing a project in a domain different from the domain scope requires system admin."} if {
	not input.credentials.is_admin
	"reader" in input.credentials.roles
	not identity_domain.domain_matches_domain_scope
}

violation contains {"field": "domain_id", "msg": "showing a project requires system admin or `reader` role with system scope or domain scope."} if {
	not input.credentials.is_admin
	not "reader" in input.credentials.roles
	identity_domain.domain_matches_domain_scope
}
