# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for showing project details
package identity.resource.project.show

import data.common.grant
import data.common.identity_domain
import data.common.tag as tag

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

allow if {
	grant.anywhere("admin")
}

allow if {
	grant.system("reader")
}

allow if {
	grant.domain("reader", input.existing.project.domain_id)
}

# A caller scoped to the project itself may show it, as in python-keystone
# (`project_id:%(target.project.id)s`). A delegated caller must match the
# delegation's own project.
allow if {
	grant.any_on_project(input.existing.project)
	tag.is_own_project
}

violation contains {"field": "domain_id", "msg": "showing a project in a domain different from the domain scope requires system admin."} if {
	not input.credentials.is_admin
	grant.anywhere("reader")
	not identity_domain.domain_matches_domain_scope
}

violation contains {"field": "domain_id", "msg": "showing a project requires system admin or `reader` role with system scope or domain scope."} if {
	not input.credentials.is_admin
	not grant.anywhere("reader")
	identity_domain.domain_matches_domain_scope
}
