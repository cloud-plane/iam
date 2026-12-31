package test_region_update

import data.identity.region.update
import data.test_facts

test_allowed if {
	update.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}, "target": {"region": {"description": "updated"}}})
	update.allow with input as test_facts.bound({"credentials": {"is_admin": true}, "target": {"region": {"description": "updated"}}})
}

test_forbidden if {
	not update.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["reader"]}, "target": {"region": {"description": "updated"}}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}, "target": {"region": {"description": "updated"}}})
}
