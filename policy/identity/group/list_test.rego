package test_group_list

import data.identity.group.list
import data.test_facts

test_allowed if {
	list.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	list.allow with input as test_facts.bound({"credentials": {"roles": [], "is_admin": true}})
	list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
	list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "foo"}, "target": {"group": {"domain_id": "foo"}}})
}

test_forbidden if {
	not list.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "target": {"group": {"domain_id": "foo1"}}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}, "target": {"group": {"domain_id": "foo"}}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "foo"}, "target": {"group": {"domain_id": "foo2"}}})
}
