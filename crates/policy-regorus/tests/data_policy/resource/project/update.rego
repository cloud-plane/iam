# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for updating projects
package identity.resource.project.update

import data.common.grant
import data.common.identity_domain
import data.common.service_delegation

# Update a project.
#
# The `input.target.project` is the update patch (ProjectUpdate):
#   description: string (optional)  The project description.
#   enabled:     bool (optional)    Whether the project is enabled.
#   name:        string (optional)  The project name.
#
# The `input.existing.project` is the stored resource object (Project):
#   description: string (optional)  The project description.
#   domain_id:   string             The ID of the domain for the project.
#   enabled:     bool               Whether the project is enabled.
#   id:          string             The project ID.
#   name:        string             The project name.
#   is_domain:   bool               Whether the project also acts as a domain.
#   parent_id:   string (optional)  The ID of the parent project.
#
default allow := false

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

allow if {
	grant.anywhere("admin")
	service_delegation.write_access
}

allow if {
	grant.domain("manager", input.existing.project.domain_id)
	not moves_to_unmanaged
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": "updating a project requires system admin or `manager` role in the domain scope."} if {
	not input.credentials.is_admin
	not grant.anywhere("manager")
	identity_domain.domain_matches_domain_scope
}

violation contains service_delegation.refusal if service_delegation.delegated_service

# The new object names a domain the subject does not manage.
moves_to_unmanaged if {
	domain := input.target.project.domain_id
	domain != null
	not grant.domain("manager", domain)
}
