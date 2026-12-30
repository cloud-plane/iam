# METADATA
# title: Operation decisions
# description: |
#   Shared decisions of the `operation/*` entrypoints, driven by
#   `common.operation_rules`. They only relate the resource to where the caller
#   holds a role (`common.grant`), so they work for a token without a scope.
package common.operation

import data.common.grant
import data.common.operation_rules
import data.common.user_access_token

rules := operation_rules.actions[input.target.operation]

# A rule of the operation is met for the resource.
holds(resource) if holds_action(input.target.operation, resource)

# A rule of the named action is met for the resource.
holds_action(action, resource) if {
	some rule in operation_rules.actions[action]
	held(rule, resource)
	account_access(rule)
}

# `on: authenticated` needs a user, no role.
held(rule, _) if {
	rule.on == "authenticated"
	input.credentials.user_id != ""
}

held(rule, resource) if {
	rule.on == "anywhere"
	grant.anywhere(rule.role)
	delegation_bound(rule, resource)
}

held(rule, resource) if {
	rule.on == "global"
	grant.global(rule.role)
	delegation_bound(rule, resource)
}

# A row of another service that counts a role on every resource would let a
# credential delegated to one project reach the others. Under a delegation it
# holds only on the project the delegation is bound to.
delegation_bound(rule, _) if not rule.external

delegation_bound(_, _) if not input.credentials.is_delegated

delegation_bound(_, resource) if {
	input.credentials.is_delegated
	resource.project_id == input.credentials.delegated_project_id
}

held(rule, _) if {
	rule.on == "system"
	grant.system(rule.role)
}

held(rule, resource) if {
	rule.on == "domain"
	grant.domain(rule.role, resource.domain_id)
}

held(rule, resource) if {
	rule.on == "project"
	grant.project(rule.role, {"id": resource.project_id})
}

# A protected operation needs `openstack:account` of an application.
account_access(rule) if not rule.protected

account_access(rule) if {
	rule.protected
	user_access_token.account_access
}

# The operation is on the table and was named.
known if rules

# A service acting under a delegation reaches reads only, so that it can never
# create lasting access as the user (ADR 0036 section 8.1).
mutation_allowed if {
	data.common.service_delegation.write_access
}

# A rule that counts for any resource: on the system, or `global`.
holds_everywhere if {
	some rule in rules
	rule.on in {"system", "global"}
	held(rule, {})
	account_access(rule)
}
