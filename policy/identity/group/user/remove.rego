# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for removing a user from a group
package identity.group.user.remove

import data.common.identity_domain
import data.common.service_delegation

# Removing a user from a group.
#
# The `input.existing.group` is the stored group object and
# `input.existing.user` is the stored user object (`null` when the object does
# not exist, which only `admin` is allowed to pass to receive the 404).
#
default allow := false

allow if {
	"admin" in input.credentials.roles
	service_delegation.write_access
}

allow if {
	"manager" in input.credentials.roles
	identity_domain.membership_domains_match_domain_scope
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": "removing a user from a group in a domain different to the domain scope requires `admin` role."} if {
	not "admin" in input.credentials.roles
	"manager" in input.credentials.roles
	not identity_domain.membership_domains_match_domain_scope
}

violation contains {"field": "domain_id", "msg": "removing a user from a group requires a manager role with the domain scope."} if {
	not "admin" in input.credentials.roles
	not "manager" in input.credentials.roles
}

violation contains service_delegation.refusal if service_delegation.delegated_service
