# METADATA
# description: Common policies for token operations
package common.token

import data.common.grant

foreign_token_restriction if {
	token_restriction_domain_id != null
	token_restriction_domain_id != input.credentials.domain_id
}

own_token_restriction if {
	token_restriction_domain_id != null
	token_restriction_domain_id == input.credentials.domain_id
}

# Resolve token restriction domain_id from target or existing, depending
# on the operation (create/show/delete vs update).
token_restriction_domain_id := input.target.restriction.domain_id if {
	input.target.restriction.domain_id
}

token_restriction_domain_id := input.existing.restriction.domain_id if {
	input.existing.restriction.domain_id
}

own_token_restriction_held(role) if {
	token_restriction_domain_id != null
	grant.domain(role, token_restriction_domain_id)
}

# A restriction made for oneself stays in the domain of the user.
restriction_in_users_domain if {
	not token_restriction_domain_id
}

restriction_in_users_domain if {
	token_restriction_domain_id == null
}

restriction_in_users_domain if {
	token_restriction_domain_id in {object.get(input.credentials, "user_domain_id", null), object.get(input.credentials, "domain_id", null)}
}
