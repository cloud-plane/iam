package test_mapping_ruleset_create

import data.identity.mapping.ruleset.create
import data.test_facts

test_allowed_admin if {
	create.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
}

test_allowed_is_admin if {
	create.allow with input as test_facts.bound({"credentials": {"roles": [], "is_admin": true}, "target": {"mapping": {"rules": [{"identity": {"is_system": true}}]}}})
}

test_allowed_manager_own_domain if {
	create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "fixed"}}}})
}

test_forbidden_manager_claims_mode if {
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "claims_or_mapping"}}}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "claims_only"}}}})
}

test_forbidden_manager_foreign_domain if {
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d2"}}})
}

test_forbidden_manager_global if {
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"domain_resolution_mode": {"type": "fixed"}}}})
}

test_forbidden_manager_system_ruleset if {
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "fixed"}, "rules": [{"identity": {"is_system": true}}]}}})
}

test_forbidden_reader if {
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d1"}, "domain_resolution_mode": {"type": "fixed"}}})
}

test_violation_claims_mode if {
	create.violation with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "claims_or_mapping"}}}})
}

test_violation_foreign_domain if {
	create.violation with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d2"}}})
}

test_allowed_manager_own_domain_scopes if {
	create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "fixed"}, "rules": [{"authorizations": [{"type": "domain", "domain_id": "d1"}, {"type": "project", "project_id": "p1", "project_domain_id": "d1"}]}]}}})
}

test_forbidden_manager_system_authorization if {
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "fixed"}, "rules": [{"authorizations": [{"type": "system", "system_id": "all"}]}]}}})
	create.violation with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "fixed"}, "rules": [{"authorizations": [{"type": "system", "system_id": "all"}]}]}}})
}

test_forbidden_manager_foreign_domain_authorization if {
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "fixed"}, "rules": [{"authorizations": [{"type": "domain", "domain_id": "d2"}]}]}}})
}

test_forbidden_manager_foreign_project_authorization if {
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "fixed"}, "rules": [{"authorizations": [{"type": "project", "project_id": "p2", "project_domain_id": "d2"}]}]}}})
}

test_allowed_admin_system_authorization if {
	create.allow with input as test_facts.bound({"credentials": {"roles": ["admin"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d1", "rules": [{"authorizations": [{"type": "system", "system_id": "all"}]}]}}})
}

test_allowed_manager_own_domain_group if {
	create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "fixed"}, "rules": [{"groups": [{"group_name": "admins", "group_domain_id": "d1"}]}]}}})
}

test_allowed_manager_default_domain_group if {
	create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "fixed"}, "rules": [{"groups": [{"group_name": "admins"}]}]}}})
}

test_forbidden_manager_foreign_domain_group if {
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "fixed"}, "rules": [{"groups": [{"group_name": "admins", "group_domain_id": "d2"}]}]}}})
	create.violation with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "fixed"}, "rules": [{"groups": [{"group_name": "admins", "group_domain_id": "d2"}]}]}}})
}

test_allowed_admin_foreign_domain_group if {
	create.allow with input as test_facts.bound({"credentials": {"roles": ["admin"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "fixed"}, "rules": [{"groups": [{"group_name": "admins", "group_domain_id": "d2"}]}]}}})
}

test_forbidden_manager_foreign_user_domain if {
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "fixed"}, "rules": [{"name": "r", "identity": {"identity_mode": "local", "user_name": "x", "user_domain_id": "d2"}}]}}})
	create.violation with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "fixed"}, "rules": [{"name": "r", "identity": {"identity_mode": "local", "user_name": "x", "user_domain_id": "d2"}}]}}})
}

test_allowed_manager_own_user_domain if {
	create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "fixed"}, "rules": [{"name": "r", "identity": {"identity_mode": "local", "user_name": "x", "user_domain_id": "d1"}}]}}})
}

test_allowed_admin_foreign_user_domain if {
	create.allow with input as test_facts.bound({"credentials": {"roles": ["admin"], "domain_id": "d1"}, "target": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "fixed"}, "rules": [{"name": "r", "identity": {"identity_mode": "local", "user_name": "x", "user_domain_id": "d2"}}]}}})
}

rules_granting(roles) := [{"identity": {}, "authorizations": [{"type": "project", "project_id": "p", "project_domain_id": "d1", "roles": roles}]}]

manager_request(mapping) := test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": mapping}, "existing": {"mapping": {"domain_id": "d1", "rules": []}}})

test_manager_may_map_the_roles_of_a_domain if {
	roles := [{"id": "1", "name": "manager"}, {"id": "2", "name": "member"}, {"id": "3", "name": "reader"}, {"id": "4", "name": "scim_provisioner"}]
	create.allow with input as manager_request({"domain_id": "d1", "rules": rules_granting(roles)})
}

test_manager_may_not_map_other_roles if {
	not create.allow with input as manager_request({"domain_id": "d1", "rules": rules_granting([{"id": "1", "name": "admin"}])})
	not create.allow with input as manager_request({"domain_id": "d1", "rules": rules_granting([{"id": "1", "name": "service"}])})
	not create.allow with input as manager_request({"domain_id": "d1", "rules": rules_granting([{"id": "1", "name": "member", "domain_id": "d1"}])})
	not create.allow with input as manager_request({"domain_id": "d1", "rules": rules_granting([{"id": "1", "name": ""}])})
}
