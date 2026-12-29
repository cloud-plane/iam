# METADATA
# custom:
#   account_access: required
#   operation: write
# title: Delete service grant
# description: Policy for revoking one service grant (ADR 0036 §4.2)
package identity.service_grant.delete

import data.common.service_delegation
import data.common.service_grant as sg
import data.common.user_access_token

# The `input.existing.service_grant` is the stored grant, or `{"id": ...}`
# only when it does not exist. The `input.target` is null.
#
# The grantee service may delete its own grants (e.g. Heat at stack
# delete); it may not list them.
default allow := false

allow if {
	sg.may_manage(input.existing.service_grant)
	user_access_token.account_access
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
