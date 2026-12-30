# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for removing a user from a group
package identity.group.user.remove

import data.common.grant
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
	grant.anywhere("admin")
	service_delegation.write_access
}

allow if {
	grant.anywhere("manager")
	identity_domain.membership_domains_match_domain_scope
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": "removing a user from a group in a domain different to the domain scope requires `admin` role."} if {
	not grant.anywhere("admin")
	grant.anywhere("manager")
	not identity_domain.membership_domains_match_domain_scope
}

violation contains {"field": "domain_id", "msg": "removing a user from a group requires a manager role with the domain scope."} if {
	not grant.anywhere("admin")
	not grant.anywhere("manager")
}

violation contains service_delegation.refusal if service_delegation.delegated_service
