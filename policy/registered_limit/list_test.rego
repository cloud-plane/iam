package test_registered_limit_list

import data.identity.registered_limit.list
import data.test_facts

test_allowed if {
	list.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	list.allow with input as test_facts.bound({"credentials": {"is_admin": true}})
	list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
	list.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "project_id": "p1"}})
	list.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "domain_id": "d1"}})
}

test_forbidden if {
	not list.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"]}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "system": null, "project_id": null, "domain_id": null}})
}
