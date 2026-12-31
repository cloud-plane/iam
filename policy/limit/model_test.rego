package test_limit_model

import data.identity.limit.model
import data.test_facts

test_allowed if {
	model.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	model.allow with input as test_facts.bound({"credentials": {"is_admin": true}})
	model.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
	model.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "project_id": "p1"}})
	model.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "domain_id": "d1"}})
}

test_forbidden if {
	not model.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not model.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "system": null, "project_id": null, "domain_id": null}})
}
