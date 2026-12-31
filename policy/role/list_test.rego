package test_role_list

import data.identity.role.list
import data.test_facts

test_allowed if {
	#list.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	list.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain_a"}, "target": {"role": {"domain_id": "domain_a"}}})
}

test_forbidden if {
	not list.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "domain_a"}, "target": {"role": {"domain_id": "domain_b"}}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain_a"}, "target": {"role": {"domain_id": "domain_b"}}})
}
