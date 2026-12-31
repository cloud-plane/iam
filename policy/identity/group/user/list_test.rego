package test_group_user_list

import data.identity.group.user.list
import data.test_facts

test_allowed if {
	list.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "foo"}, "existing": {"group": {"domain_id": "foo"}}})
}

test_forbidden if {
	not list.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "foo"}, "existing": {"group": {"domain_id": "foo1"}}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"]}, "existing": {"group": {"domain_id": "foo"}}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "foo"}, "existing": {"group": null}})
}
