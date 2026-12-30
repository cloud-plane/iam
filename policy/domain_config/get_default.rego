# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for reading the global domain configuration defaults
package identity.domain_config.get_default

import data.common.grant
import data.common.service_delegation

# Read (GET) the global defaults a domain without its own configuration falls
# back to. The defaults hold no secrets.
#
# `input.target.group`  (optional) is the addressed group.
# `input.target.option` (optional) is the addressed option.
# `input.existing` is null.

default allow := false

allow if {
	grant.anywhere("admin")
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

# Any authenticated reader may see the defaults.
allow if {
	grant.anywhere("reader")
	service_delegation.write_access
}

# A domain manager may see the defaults.
allow if {
	grant.anywhere("manager")
	service_delegation.write_access
}

violation contains {"field": "", "msg": "reading the domain configuration defaults requires an authenticated `reader`, `manager` or admin."} if {
	not allow
}

violation contains service_delegation.refusal if service_delegation.delegated_service
