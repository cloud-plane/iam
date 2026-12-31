package test_role_delete

import data.identity.role.delete
import data.test_facts

test_allowed if {
	delete.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	delete.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain_a"}, "existing": {"role": {"domain_id": "domain_a"}}})
}

test_forbidden if {
	not delete.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not delete.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "domain"}, "existing": {"role": {"domain_id": "other_domain"}}})
	not delete.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain"}, "existing": {"role": {"domain_id": "other_domain"}}})
}

test_manager_may_not_delete_a_global_role if {
	not delete.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain"}, "existing": {"role": {"domain_id": null}}})
}
