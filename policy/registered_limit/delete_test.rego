package test_registered_limit_delete

import data.identity.registered_limit.delete
import data.test_facts

test_allowed if {
	delete.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	delete.allow with input as test_facts.bound({"credentials": {"is_admin": true}})
}

test_forbidden if {
	not delete.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not delete.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
	not delete.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "project_id": "p1"}})
	not delete.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "domain_id": "d1"}})
}
