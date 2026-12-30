# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for viewing identity user details
package identity.user.show

import data.common.grant
import data.common.identity_domain
import data.common.permission

# Show user.
#
# The `input.existing.user` is the stored user object (User):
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

allow if permission.allowed("identity:user:show", input.existing.user)

allow if {
	input.credentials.is_admin
}

violation contains {"field": "domain_id", "msg": "reading a user in domain different to the domain scope requires `admin` role."} if {
	not grant.anywhere("admin")
	grant.anywhere("manager")
	not identity_domain.domain_matches_domain_scope
}

violation contains {"field": "domain_id", "msg": "reading a user requires a reader role with the domain scope."} if {
	not grant.anywhere("admin")
	not grant.anywhere("reader")
	identity_domain.domain_matches_domain_scope
}
