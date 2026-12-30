# METADATA
# custom:
#   account_access: conditional
#   operation: write
# description: Policy for updating identity user
package identity.user.update

import data.common.grant
import data.common.identity_domain
import data.common.revocation as revocation_common
import data.common.service_delegation
import data.common.user_access_token

# Update an existing user
#
# The `input.target.user` is the update patch (UserUpdate):
#   default_project_id:  string (optional)  The ID of the default project for the user.
#   enabled:             bool (optional)     If the user is enabled.
#   name:               string (optional)    The user name.
#   options:             object (optional)   The resource options for the user.
#   password:            string (optional)   The password for the user.
#
# The `input.existing.user` is the stored user object (UserResponse):
#   default_project_id:  string (optional)   The ID of the default project for the user.
#   domain_id:           string              User domain ID.
#   enabled:             bool                If the user is enabled.
#   id:                  string              User ID.
#   name:               string              User name.
#   options:             object (optional)    The resource options for the user.
#   password_expires_at: string (optional)    The date and time when the password expires.
#
default allow := false

# Updating the caller's own record can set the password or MFA options, which
# changes who can act as the user later.
own_record if input.existing.user.id == input.credentials.user_id

sign_in_access if not own_record

sign_in_access if user_access_token.account_access

allow if {
	revocation_common.fresh
	grant.anywhere("admin")
	sign_in_access
	service_delegation.write_access
}

allow if {
	revocation_common.fresh
	input.credentials.is_admin
	sign_in_access
	service_delegation.write_access
}

allow if {
	revocation_common.fresh
	grant.domain("manager", input.existing.user.domain_id)
	not moves_to_unmanaged
	sign_in_access
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": "updating a user in domain different to the domain scope requires `admin` role."} if {
	not grant.anywhere("admin")
	grant.anywhere("manager")
	input.existing.user.domain_id != input.credentials.domain_id
}

violation contains {"field": "domain_id", "msg": "updating a user requires a manager role with the domain scope."} if {
	not grant.anywhere("admin")
	not grant.anywhere("manager")
	identity_domain.domain_matches_domain_scope
}

violation contains service_delegation.refusal if service_delegation.delegated_service

# The new object names a domain the subject does not manage.
moves_to_unmanaged if {
	domain := input.target.user.domain_id
	domain != null
	not grant.domain("manager", domain)
}
