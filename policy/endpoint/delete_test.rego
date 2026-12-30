package test_endpoint_delete

import data.identity.endpoint.delete
import data.test_facts

test_allowed if {
	delete.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	delete.allow with input as test_facts.bound({"credentials": {"is_admin": true}})
}

test_forbidden if {
	not delete.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not delete.allow with input as test_facts.bound({"credentials": {"roles": ["reader"]}})
	not delete.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}})
}
