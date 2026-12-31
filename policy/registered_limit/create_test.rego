package test_registered_limit_create

import data.identity.registered_limit.create
import data.test_facts

test_allowed if {
	create.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	create.allow with input as test_facts.bound({"credentials": {"is_admin": true}})
}

test_forbidden if {
	not create.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "project_id": "p1"}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "domain_id": "d1"}})
}
