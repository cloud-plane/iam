# METADATA
# description: |
#   Decisions driven by data: which role, at which level of the resource's
#   location, permits an action. Direct grants of an action on one object are
#   passed in `input.facts.actions`.
package common.permission

import data.common.grant
import data.common.permission_data

allowed(action, resource) if {
	some rule in permission_data.actions[action]
	holds(rule, resource)
}

allowed(action, resource) if {
	some g in input.facts.actions
	g.action == action
	g.object == resource.id
}

holds(rule, _) if {
	rule.on == "anywhere"
	grant.anywhere(rule.role)
}

holds(rule, _) if {
	rule.on == "system"
	grant.system(rule.role)
}

holds(rule, resource) if {
	rule.on == "domain"
	grant.domain(rule.role, resource.domain_id)
}

holds(rule, resource) if {
	rule.on == "project"
	grant.project(rule.role, {"id": resource.project_id})
}
