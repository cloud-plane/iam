# METADATA
# title: Application credential management helpers
# description: >
#   Shared predicates for identity.user.application_credential.* write
#   policies. Delegation facts come from the authentication chain
#   (`input.credentials.auth_type`, `is_delegated`, `unrestricted`), never
#   from the token scope (security model I1/I2).
package common.application_credential

# METADATA
# description: >
#   Application credentials may be managed by a caller that is not acting
#   through a delegation, or through an unrestricted application
#   credential. Matches python keystone (`_check_unrestricted_application_
#   credential` and `_block_delegated_token_app_creds`): a restricted
#   application credential, a trust or any other delegated chain cannot
#   mint or remove application credentials, so it cannot turn itself into
#   an unrestricted one.
may_manage if {
	not object.get(input.credentials, "is_delegated", false)
}

may_manage if {
	input.credentials.auth_type == "application_credential"
	input.credentials.unrestricted == true
}
