# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for deleting project tags
package identity.resource.project.tag.delete

import data.common.grant
import data.common.identity_domain
import data.common.service_delegation

# Deleting the tags of a project.
#
# The `input.target.tag` is the tag being deleted (absent when deleting all tags).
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
	grant.anywhere("admin")
	service_delegation.write_access
}

allow if {
	identity_domain.holds_on_domain("manager")
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": "deleting the tags of a project requires system admin or `manager` role in the domain scope."} if {
	not input.credentials.is_admin
	not grant.anywhere("manager")
	identity_domain.domain_matches_domain_scope
}

violation contains service_delegation.refusal if service_delegation.delegated_service
