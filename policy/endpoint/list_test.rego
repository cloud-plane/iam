package test_endpoint_list

import data.identity.endpoint.list
import data.test_facts

test_allowed if {
	list.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	list.allow with input as test_facts.bound({"credentials": {"is_admin": true}})
	list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
}

test_forbidden if {
	not list.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"]}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "domain"}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}})
}
