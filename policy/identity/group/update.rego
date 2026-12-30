# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for updating identity groups
package identity.group.update

import data.common.grant
import data.common.identity_domain
import data.common.service_delegation

# Update an existing user group
#
# The `input.target.group` is the update patch (GroupUpdate):
#   name:         string (optional)  Group name.
#   description:  string (optional)  Group description.
#
# The `input.existing.group` is the stored group object:
#   domain_id:    string            Group domain ID.
#   description:  string (optional)  Group description.
#   id:           string            Group ID.
#   name:         string            Group name.
#
default allow := false

allow if {
	grant.anywhere("admin")
	service_delegation.write_access
}

allow if {
	identity_domain.holds_on_domain("manager")
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": "updating a user group in domain different to the domain scope requires `admin` role."} if {
	not grant.anywhere("admin")
	grant.anywhere("manager")
	not identity_domain.domain_matches_domain_scope
}

violation contains {"field": "domain_id", "msg": "updating a user group requires a manager role with the domain scope."} if {
	not grant.anywhere("admin")
	not grant.anywhere("manager")
	identity_domain.domain_matches_domain_scope
}

violation contains service_delegation.refusal if service_delegation.delegated_service
