# METADATA
# title: User access token helper
# description: >
#   Shared predicates for a user's own `openstack:api` token (ADR 0049
#   section 9). The application holding it may do what the user may, except
#   the protected operations: those that reveal a secret or change who can act
#   as the user later. Every `allow` rule of such a policy requires
#   `account_access`.
package common.user_access_token

# METADATA
# description: True when the caller presented a user's own OAuth2 access token.
presented if {
	input.credentials.auth_type == "oauth2_access_token"
}

# METADATA
# description: >
#   True unless an application was not granted `openstack:account`. Stated
#   positively, so that a missing scope refuses.
account_access if not presented

account_access if "openstack:account" in input.credentials.oauth2_scopes
