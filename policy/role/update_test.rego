package test_role_update

import data.identity.role.update
import data.test_facts

test_allowed if {
	update.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain_a"}, "existing": {"role": {"domain_id": "domain_a"}}})
}

test_forbidden if {
	not update.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "domain"}, "existing": {"role": {"domain_id": "other_domain"}}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain"}, "existing": {"role": {"domain_id": "other_domain"}}})
}

manager := {"roles": ["manager"], "domain_id": "domain"}

test_manager_may_not_update_a_global_role if {
	not update.allow with input as test_facts.bound({"credentials": manager, "target": {"role": {"name": "other"}}, "existing": {"role": {"domain_id": null}}})
}

# The target is the request body: it must not say where the role belongs.
test_manager_may_not_claim_a_role_by_the_request if {
	not update.allow with input as test_facts.bound({"credentials": manager, "target": {"role": {"domain_id": "domain"}}, "existing": {"role": {"domain_id": null}}})
	not update.allow with input as test_facts.bound({"credentials": manager, "target": {"role": {"domain_id": "domain"}}, "existing": {"role": {"domain_id": "other_domain"}}})
}
