# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for deleting domains
package identity.resource.domain.delete

import data.common.grant
import data.common.service_delegation

# Delete a domain.
#
# The `input.target` is null.
# The `input.existing.domain` is the stored resource object (Domain):
#   description: string (optional)  The domain description.
#   enabled:     bool               Whether the domain is enabled.
#   id:          string             The domain ID.
#   name:        string             The domain name.
#
default allow := false

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

allow if {
	grant.anywhere("admin")
	service_delegation.write_access
}

violation contains {"field": "", "msg": "deleting domains requires system admin privileges."} if {
	not input.credentials.is_admin
}

violation contains service_delegation.refusal if service_delegation.delegated_service
