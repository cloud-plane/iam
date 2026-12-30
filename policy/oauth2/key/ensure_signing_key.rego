# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for idempotently ensuring a domain's OAuth2 signing key exists (ADR 0026 §3)
package identity.oauth2.key.ensure_signing_key

import data.common.grant
import data.common.service_delegation

# Ensure a domain's OAuth2 signing key exists (POST .../ensure-signing-key).
#
# SystemAdmin-only, same as rotate_signing_key: this is a bootstrap/repair
# operation for a domain that was created outside the Rust API's own
# `create_domain` event path (e.g. a domain provisioned by the legacy
# Python `keystone-manage bootstrap`, which never fires `Oauth2KeyHook`).

default allow := false

allow if {
	grant.anywhere("admin")
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

violation contains {"field": "role", "msg": msg} if {
	not grant.anywhere("admin")
	not input.credentials.is_admin
	msg := "ensuring an OAuth2 domain signing key requires SystemAdmin."
}

violation contains service_delegation.refusal if service_delegation.delegated_service
