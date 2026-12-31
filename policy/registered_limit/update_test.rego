package test_registered_limit_update

import data.identity.registered_limit.update
import data.test_facts

test_allowed if {
	update.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	update.allow with input as test_facts.bound({"credentials": {"is_admin": true}})
}

test_forbidden if {
	not update.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "project_id": "p1"}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "domain_id": "d1"}})
}
