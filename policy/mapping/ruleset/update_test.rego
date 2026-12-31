package test_mapping_ruleset_update

import data.identity.mapping.ruleset.update
import data.test_facts

test_allowed_admin if {
	update.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
}

test_allowed_is_admin if {
	update.allow with input as test_facts.bound({"credentials": {"is_admin": true}})
}

test_allowed_manager_own if {
	update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "existing": {"mapping": {"domain_id": "d1", "rules": []}}})
}

test_forbidden_manager_system_ruleset if {
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "existing": {"mapping": {"domain_id": "d1", "rules": [{"identity": {"is_system": true}}]}}})
}

test_forbidden_manager_foreign if {
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "existing": {"mapping": {"domain_id": "d2", "rules": []}}})
}

test_forbidden_reader if {
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "d1"}, "existing": {"mapping": {"domain_id": "d1", "rules": []}}})
}

test_violation_system_ruleset if {
	update.violation with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "existing": {"mapping": {"domain_id": "d1", "rules": [{"identity": {"is_system": true}}]}}})
}

test_allowed_manager_own_domain_scope if {
	update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "existing": {"mapping": {"domain_id": "d1", "rules": []}}, "target": {"mapping": {"rules": [{"authorizations": [{"type": "domain", "domain_id": "d1"}]}]}}})
}

test_forbidden_manager_system_authorization if {
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "existing": {"mapping": {"domain_id": "d1", "rules": []}}, "target": {"mapping": {"rules": [{"authorizations": [{"type": "system", "system_id": "all"}]}]}}})
	update.violation with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "existing": {"mapping": {"domain_id": "d1", "rules": []}}, "target": {"mapping": {"rules": [{"authorizations": [{"type": "system", "system_id": "all"}]}]}}})
}

test_forbidden_manager_foreign_project_authorization if {
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "existing": {"mapping": {"domain_id": "d1", "rules": []}}, "target": {"mapping": {"rules": [{"authorizations": [{"type": "project", "project_id": "p2", "project_domain_id": "d2"}]}]}}})
}

test_forbidden_manager_mutation_foreign_domain_authorization if {
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "existing": {"mapping": {"domain_id": "d1", "rules": []}}, "target": {"mapping": {"mutations": [{"operation": "insert", "rule": {"authorizations": [{"type": "domain", "domain_id": "d2"}]}}]}}})
}

test_allowed_admin_mutation_system_authorization if {
	update.allow with input as test_facts.bound({"credentials": {"roles": ["admin"], "domain_id": "d1"}, "existing": {"mapping": {"domain_id": "d1", "rules": []}}, "target": {"mapping": {"mutations": [{"operation": "insert", "rule": {"authorizations": [{"type": "system", "system_id": "all"}]}}]}}})
}

test_forbidden_manager_foreign_domain_group if {
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"rules": [{"groups": [{"group_name": "admins", "group_domain_id": "d2"}]}]}}, "existing": {"mapping": {"domain_id": "d1", "rules": []}}})
	update.violation with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"rules": [{"groups": [{"group_name": "admins", "group_domain_id": "d2"}]}]}}, "existing": {"mapping": {"domain_id": "d1", "rules": []}}})
}

test_forbidden_manager_mutation_foreign_domain_group if {
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"mutations": [{"operation": "insert", "rule": {"groups": [{"group_name": "admins", "group_domain_id": "d2"}]}}]}}, "existing": {"mapping": {"domain_id": "d1", "rules": []}}})
}

test_allowed_manager_own_domain_group if {
	update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"rules": [{"groups": [{"group_name": "admins", "group_domain_id": "d1"}]}]}}, "existing": {"mapping": {"domain_id": "d1", "rules": []}}})
}

test_forbidden_manager_foreign_user_domain if {
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"rules": [{"name": "r", "identity": {"identity_mode": "local", "user_name": "x", "user_domain_id": "d2"}}]}}, "existing": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "claims_or_mapping", "allowed_domains": ["d1", "d2"]}, "rules": []}}})
	update.violation with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"rules": [{"name": "r", "identity": {"identity_mode": "local", "user_name": "x", "user_domain_id": "d2"}}]}}, "existing": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "claims_or_mapping", "allowed_domains": ["d1", "d2"]}, "rules": []}}})
}

test_forbidden_manager_claim_user_domain if {
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"rules": [{"name": "r", "identity": {"identity_mode": "local", "user_name": "x", "user_domain_id": "${claims.dom}"}}]}}, "existing": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "claims_or_mapping", "allowed_domains": ["d1", "d2"]}, "rules": []}}})
}

test_forbidden_manager_mutation_foreign_user_domain if {
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"mutations": [{"operation": "insert", "rule": {"name": "r", "identity": {"identity_mode": "local", "user_name": "x", "user_domain_id": "d2"}}}]}}, "existing": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "claims_or_mapping", "allowed_domains": ["d1", "d2"]}, "rules": []}}})
}

test_allowed_manager_default_user_domain if {
	update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": {"rules": [{"name": "r", "identity": {"identity_mode": "local", "user_name": "x"}}]}}, "existing": {"mapping": {"domain_id": "d1", "domain_resolution_mode": {"type": "claims_or_mapping", "allowed_domains": ["d1", "d2"]}, "rules": []}}})
}

rules_granting(roles) := [{"identity": {}, "authorizations": [{"type": "project", "project_id": "p", "project_domain_id": "d1", "roles": roles}]}]

manager_request(mapping) := test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "d1"}, "target": {"mapping": mapping}, "existing": {"mapping": {"domain_id": "d1", "rules": []}}})

test_manager_may_map_the_roles_of_a_domain if {
	roles := [{"id": "1", "name": "manager"}, {"id": "2", "name": "member"}, {"id": "3", "name": "reader"}, {"id": "4", "name": "scim_provisioner"}]
	update.allow with input as manager_request({"domain_id": "d1", "rules": rules_granting(roles)})
}

test_manager_may_not_map_other_roles if {
	not update.allow with input as manager_request({"domain_id": "d1", "rules": rules_granting([{"id": "1", "name": "admin"}])})
	not update.allow with input as manager_request({"domain_id": "d1", "rules": rules_granting([{"id": "1", "name": "service"}])})
	not update.allow with input as manager_request({"domain_id": "d1", "rules": rules_granting([{"id": "1", "name": "member", "domain_id": "d1"}])})
	not update.allow with input as manager_request({"domain_id": "d1", "rules": rules_granting([{"id": "1", "name": ""}])})
}

test_manager_may_not_insert_a_rule_mapping_admin if {
	mutation := {"operation": "insert", "rule": rules_granting([{"id": "1", "name": "admin"}])[0]}
	not update.allow with input as manager_request({"mutations": [mutation]})
}
