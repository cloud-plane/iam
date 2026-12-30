package test_grant

import data.common.grant
import data.common.permission

facts := {
	"system": [],
	"domains": {"d1": ["manager", "reader"], "d2": ["manager"]},
	"projects": {"child": ["member", "reader"], "bounded": ["member"]},
	"anywhere": ["manager", "member", "reader"],
}

test_roles_hold_on_their_place_only if {
	grant.domain("manager", "d1") with input.facts as facts
	not grant.domain("manager", "d3") with input.facts as facts
	grant.project("member", {"id": "child"}) with input.facts as facts
	not grant.project("member", {"id": "parent"}) with input.facts as facts
	not grant.system("reader") with input.facts as facts
}

# Keystone applies the implied roles: nothing is added here.
test_nothing_is_implied_by_the_helper if {
	not grant.project("reader", {"id": "bounded"}) with input.facts as facts
}

test_anywhere_and_any_on_project if {
	grant.anywhere("manager") with input.facts as facts
	not grant.anywhere("admin") with input.facts as facts
	grant.any_on_project({"id": "child"}) with input.facts as facts
	not grant.any_on_project({"id": "other"}) with input.facts as facts
}

# A caller without a scope holds grants on several domains at once: a move is
# allowed only between domains it manages.
test_update_needs_every_named_domain if {
	data.identity.user.update.allow with input as update("d2")
	not data.identity.user.update.allow with input as update("d3")
}

update(new_domain) := {
	"credentials": {"user_id": "me", "is_admin": false, "auth_type": "password", "is_delegated": false},
	"facts": facts,
	"target": {"user": {"domain_id": new_domain}},
	"existing": {"user": {"id": "u", "domain_id": "d1"}},
}

# Another service: nothing but its list of actions and the facts.
test_service_action_by_role_on_project if {
	permission.allowed("compute:server:show", {"project_id": "child"}) with input.facts as facts
	permission.allowed("compute:server:delete", {"project_id": "child"}) with input.facts as facts
	not permission.allowed("compute:server:delete", {"project_id": "bounded", "id": "s1"}) with input.facts as {"projects": {}}
	not permission.allowed("compute:server:unknown", {"project_id": "child"}) with input.facts as facts
}

test_direct_action_grant_holds_on_its_object_only if {
	direct := {"projects": {}, "actions": [{"action": "compute:server:show", "object": "s1"}]}
	permission.allowed("compute:server:show", {"project_id": "other", "id": "s1"}) with input.facts as direct
	not permission.allowed("compute:server:show", {"project_id": "other", "id": "s2"}) with input.facts as direct
	not permission.allowed("compute:server:delete", {"project_id": "other", "id": "s1"}) with input.facts as direct
}
