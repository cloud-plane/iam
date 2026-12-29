# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for deleting users
package identity.user.delete

import data.common.identity_domain
import data.common.revocation as revocation_common
import data.common.service_delegation

# Delete user.
#
# The `input.existing.user` is the stored user object:
#   default_project_id:  string (optional)  The ID of the default project for the user.
#   domain_id:           string            User domain ID.
#   enabled:             bool              If the user is enabled.
#   id:                  string            User ID.
#   name:               string            User name.
#   options:             object (optional)  The resource options for the user.
#   password_expires_at: string (optional)  The date and time when the password expires.
#
# The `input.target` is null
#
default allow := false

allow if {
	revocation_common.fresh
	"admin" in input.credentials.roles
	service_delegation.write_access
}

allow if {
	revocation_common.fresh
	input.credentials.is_admin
	service_delegation.write_access
}

allow if {
	revocation_common.fresh
	"manager" in input.credentials.roles
	identity_domain.domain_matches_domain_scope
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": "removing a user in domain different to the domain scope requires `admin` role."} if {
	not "admin" in input.credentials.roles
	"manager" in input.credentials.roles
	not identity_domain.domain_matches_domain_scope
}

violation contains {"field": "domain_id", "msg": "removing a user requires a manager role with the domain scope."} if {
	not "admin" in input.credentials.roles
	not "manager" in input.credentials.roles
	identity_domain.domain_matches_domain_scope
}

violation contains service_delegation.refusal if service_delegation.delegated_service
