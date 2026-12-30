# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for creating identity user
package identity.user.create

import data.common.grant
import data.common.identity_domain
import data.common.service_delegation

# Create a new user
#
# The `input.target.user` is the new user object (UserCreate):
#   default_project_id:  string (optional)  The ID of the default project for the user.
#   domain_id:           string            User domain ID.
#   enabled:             bool              If the user is enabled.
#   name:               string            The user name.
#   options:             object (optional)  The resource options for the user.
#   password:            string (optional)  The password for the user.
#
# The `input.existing` is null
#
default allow := false

allow if {
	grant.anywhere("admin")
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

allow if {
	grant.domain("manager", input.target.user.domain_id)
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": "creating a new user in domain different to the domain scope requires `admin` role."} if {
	not grant.anywhere("admin")
	grant.anywhere("manager")
	not identity_domain.domain_matches_domain_scope
}

violation contains {"field": "domain_id", "msg": "creating a new user requires a manager role with the domain scope."} if {
	not grant.anywhere("admin")
	not grant.anywhere("manager")
	identity_domain.domain_matches_domain_scope
}

violation contains service_delegation.refusal if service_delegation.delegated_service
