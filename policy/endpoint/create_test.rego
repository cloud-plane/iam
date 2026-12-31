package test_endpoint_create

import data.identity.endpoint.create
import data.test_facts

test_allowed if {
	create.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}, "target": {"endpoint": {"enabled": true}}})
	create.allow with input as test_facts.bound({"credentials": {"is_admin": true}, "target": {"endpoint": {"enabled": true}}})
}

test_forbidden if {
	not create.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["reader"]}, "target": {"endpoint": {"enabled": true}}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}, "target": {"endpoint": {"enabled": true}}})
}
