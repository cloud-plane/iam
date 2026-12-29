# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for deleting projects
package identity.resource.project.delete

import data.common.identity_domain
import data.common.service_delegation

# Delete a project.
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
	service_delegation.write_access
}

allow if {
	"admin" in input.credentials.roles
	service_delegation.write_access
}

allow if {
	"manager" in input.credentials.roles
	identity_domain.domain_matches_domain_scope
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": "deleting a project requires system admin or `manager` role in the domain scope."} if {
	not input.credentials.is_admin
	not "manager" in input.credentials.roles
	identity_domain.domain_matches_domain_scope
}

violation contains service_delegation.refusal if service_delegation.delegated_service
