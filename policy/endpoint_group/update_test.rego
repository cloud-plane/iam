package test_endpoint_group_update

import data.identity.endpoint_group.update
import data.test_facts

test_allowed if {
	update.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}, "existing": {"endpoint_group": {}}, "target": {"endpoint_group": {}}})
	update.allow with input as test_facts.bound({"credentials": {"is_admin": true}, "existing": {"endpoint_group": {}}, "target": {"endpoint_group": {}}})
}

test_forbidden if {
	not update.allow with input as test_facts.bound({"credentials": {"roles": []}, "existing": {"endpoint_group": {}}, "target": {"endpoint_group": {}}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["reader"]}, "existing": {"endpoint_group": {}}, "target": {"endpoint_group": {}}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}, "existing": {"endpoint_group": {}}, "target": {"endpoint_group": {}}})
}
