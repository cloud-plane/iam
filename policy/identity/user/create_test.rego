package test_user_create

import data.test_facts

import data.identity.user.create

test_allowed if {
	create.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "target": {"user": {"domain_id": "foo"}}})
}

test_forbidden if {
	not create.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "target": {"user": {"domain_id": "foo1"}}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}, "target": {"user": {"domain_id": "foo"}}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "foo"}, "target": {"user": {"domain_id": "foo"}}})
}
