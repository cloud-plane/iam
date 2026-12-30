# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for creating domains
package identity.resource.domain.create

import data.common.grant
import data.common.service_delegation

# Create a new domain
#
# The `input.target.domain` is the new domain object (DomainCreate):
#   description:  string (optional)  The description of the domain.
#   enabled:      bool              If set to true, domain is enabled.
#   id:           string (optional)  The domain ID.
#   name:         string            The domain name.
#
# The `input.existing` is null
#
default allow := false

allow if {
	grant.anywhere("admin")
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

violation contains {"field": "", "msg": "creating domains requires system admin privileges."} if {
	not input.credentials.is_admin
}

violation contains service_delegation.refusal if service_delegation.delegated_service
