# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for bulk-revoking a dynamic auth plugin's state
package identity.auth_plugin.revoke_all

import data.common.service_delegation

# Bulk revocation of a compromised full_auth plugin's persistent state
# (ADR 0025 §4 "Bulk Revocation on Plugin Compromise"). System-admin ONLY -
# this is a cross-domain action by construction (a plugin's provisioning
# domains and role grants can span any domain), so unlike identity-link
# create/delete there is no domain-scoped `manager` tier.
#
# The `input.target` is the plugin revocation parameters:
#   plugin_name:  string   The dynamic auth plugin whose persistent state is
#                          being revoked.
#
# The `input.existing` is null.

default allow := false

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

allow if {
	"admin" in input.credentials.roles
	input.credentials.system == "all"
	service_delegation.write_access
}

violation contains {"field": "system", "msg": msg} if {
	not allow
	msg := "bulk plugin revocation requires the `admin` role on the system scope."
}

violation contains service_delegation.refusal if service_delegation.delegated_service
