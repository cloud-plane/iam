# METADATA
# description: Shared predicates for mapping ruleset policies
package common.mapping

import data.common.grant

# Resolve domain_id from target or existing depending on operation.
# Create/List: domain_id is in input.target.mapping.
# Update/Show/Delete: domain_id is in input.existing.mapping.
ruleset_domain_id := input.target.mapping.domain_id if {
	input.target.mapping.domain_id
}

ruleset_domain_id := input.existing.mapping.domain_id if {
	input.existing.mapping.domain_id
}

own_ruleset if {
	ruleset_domain_id != null
	ruleset_domain_id == input.credentials.domain_id
}

foreign_ruleset if {
	ruleset_domain_id != null
	ruleset_domain_id != input.credentials.domain_id
}

global_ruleset if {
	ruleset_domain_id == null
}

# Any rule has is_system: true -> system mapping (immutable for update/delete).
# Checked against both target and existing to cover all operations.
is_system_ruleset if {
	input.existing.mapping.rules[_].identity.is_system == true
}

is_system_ruleset if {
	input.target.mapping.rules[_].identity.is_system == true
}

# DomainResolutionMode requires admin for non-Fixed variants.
# Serialized with tag "type": "fixed", "claims_or_mapping", "claims_only".
claims_mode_resolution if {
	mode := input.target.mapping.domain_resolution_mode
	mode.type == "claims_or_mapping"
}

claims_mode_resolution if {
	mode := input.target.mapping.domain_resolution_mode
	mode.type == "claims_only"
}

# Authorizations the request would put into a ruleset: the rules of a create or
# update payload, or the rules carried by mutations.
requested_authorization contains auth if {
	auth := input.target.mapping.rules[_].authorizations[_]
}

requested_authorization contains auth if {
	auth := input.target.mapping.mutations[_].rule.authorizations[_]
}

# A rule grants scope outside the ruleset's own domain: system scope, or a
# domain / project that belongs to another domain. The scope a mapping grants
# is minted into tokens without further checks, so a domain `manager` must not
# be able to widen it beyond their domain.
requested_rules contains rule if {
	some rule in input.target.mapping.rules
}

requested_rules contains mutation.rule if {
	some mutation in input.target.mapping.mutations
}

# A group of another domain is reaching outside the ruleset domain too: the
# login puts the user into it. Without `group_domain_id` the user's domain
# applies.
out_of_domain_authorization if {
	some rule in requested_rules
	some group in rule.groups
	object.get(group, "group_domain_id", null) != null
	group.group_domain_id != ruleset_domain_id
}

# So is a user of another domain: the login creates or reuses the user there. A
# claim template can resolve to any allowed domain, so it counts as foreign.
out_of_domain_authorization if {
	some rule in requested_rules
	object.get(rule.identity, "user_domain_id", null) != null
	rule.identity.user_domain_id != ruleset_domain_id
}

out_of_domain_authorization if {
	some auth in requested_authorization
	auth.type == "system"
}

out_of_domain_authorization if {
	some auth in requested_authorization
	auth.type == "domain"
	auth.domain_id != ruleset_domain_id
}

out_of_domain_authorization if {
	some auth in requested_authorization
	auth.type == "project"
	auth.project_domain_id != ruleset_domain_id
}

# The roles a domain `manager` may map: those of a domain, and the one of SCIM
# provisioning. The handlers take `name` and `domain_id` from the role store,
# not from the request.
managed_roles := {"manager", "member", "reader", "scim_provisioner"}

managed_role(role) if {
	role.name in managed_roles
	object.get(role, "domain_id", null) == null
}

unmanaged_role if {
	some auth in requested_authorization
	some role in auth.roles
	not managed_role(role)
}

own_ruleset_held(role) if {
	ruleset_domain_id != null
	grant.domain(role, ruleset_domain_id)
}
