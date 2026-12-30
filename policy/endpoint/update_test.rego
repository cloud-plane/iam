package test_endpoint_update

import data.identity.endpoint.update
import data.test_facts

test_allowed if {
	update.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}, "target": {"endpoint": {"enabled": false}}})
	update.allow with input as test_facts.bound({"credentials": {"is_admin": true}, "target": {"endpoint": {"enabled": false}}})
}

test_forbidden if {
	not update.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["reader"]}, "target": {"endpoint": {"enabled": false}}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}, "target": {"endpoint": {"enabled": false}}})
}
