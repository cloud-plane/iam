# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for updating (replacing or adding) project tags
package identity.resource.project.tag.update

import data.common.identity_domain
import data.common.service_delegation

# Updating the tags of a project.
#
# The `input.target.tags` is the new set of tags when replacing all tags, or
# `input.target.tag` is the single tag being added.
# The `input.existing.project` is the stored resource object (Project):
#   domain_id:    string            The ID of the domain for the project.
#   id:           string            The project ID.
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

violation contains {"field": "domain_id", "msg": "updating the tags of a project requires system admin or `manager` role in the domain scope."} if {
	not input.credentials.is_admin
	not "manager" in input.credentials.roles
	identity_domain.domain_matches_domain_scope
}

violation contains service_delegation.refusal if service_delegation.delegated_service
