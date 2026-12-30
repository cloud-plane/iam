package test_api_key_list

import data.identity.api_key.list
import data.test_facts

test_allowed if {
	list.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	list.allow with input as test_facts.bound({"credentials": {"roles": [], "is_admin": true}})
	list.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "target": {"api_key": {"domain_id": "foo"}}})
}

test_forbidden if {
	not list.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "target": {"api_key": {"domain_id": "foo1"}}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}, "target": {"api_key": {"domain_id": "foo"}}})

	# Unlike identity.user.list, `reader` is never sufficient here.
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "foo"}, "target": {"api_key": {"domain_id": "foo"}}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
}
