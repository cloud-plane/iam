package test_endpoint_group_create

import data.identity.endpoint_group.create
import data.test_facts

test_allowed if {
	create.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}, "target": {"endpoint_group": {}}})
	create.allow with input as test_facts.bound({"credentials": {"is_admin": true}, "target": {"endpoint_group": {}}})
}

test_forbidden if {
	not create.allow with input as test_facts.bound({"credentials": {"roles": []}, "target": {"endpoint_group": {}}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["reader"]}, "target": {"endpoint_group": {}}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}, "target": {"endpoint_group": {}}})
}
