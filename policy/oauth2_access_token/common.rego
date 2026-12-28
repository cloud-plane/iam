# METADATA
# title: User access token helper
# description: >
#   Shared predicate for the policies a user's own `openstack:api` token
#   reaches (ADR 0049 section 9). The token is presented by an OAuth2 client,
#   so what it reaches must stay within the target the request named. A rule
#   that allows on a role name alone, whatever the target, excludes it.
package common.user_access_token

# METADATA
# description: True when the caller presented a user's own OAuth2 access token.
presented if {
	input.credentials.auth_type == "oauth2_access_token"
}
