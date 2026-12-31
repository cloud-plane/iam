package test_region_create

import data.identity.region.create
import data.test_facts

test_allowed if {
	create.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}, "target": {"region": {}}})
	create.allow with input as test_facts.bound({"credentials": {"is_admin": true}, "target": {"region": {}}})
}

test_forbidden if {
	not create.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["reader"]}, "target": {"region": {}}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}, "target": {"region": {}}})
}
