# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for listing users of a group
package identity.group.user.list

import data.common.grant
import data.common.identity_domain

# Listing users of a group.
#
# The `input.existing.group` is the stored group object and
# `input.existing.user` is the stored user object (`null` when the object does
# not exist, which only `admin` is allowed to pass to receive the 404).
#   domain_id:    string            Group domain ID.
#
default allow := false

allow if {
	grant.anywhere("admin")
}

allow if {
	identity_domain.holds_on_domain("reader")
}

violation contains {"field": "domain_id", "msg": "listing users of a group in a domain different to the domain scope requires `admin` role."} if {
	not grant.anywhere("admin")
	grant.anywhere("reader")
	not identity_domain.domain_matches_domain_scope
}

violation contains {"field": "domain_id", "msg": "listing users of a group requires a reader role with the domain scope."} if {
	not grant.anywhere("admin")
	not grant.anywhere("reader")
}
