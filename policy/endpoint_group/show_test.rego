package test_endpoint_group_show

import data.identity.endpoint_group.show
import data.test_facts

test_allowed if {
	show.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}, "existing": {"endpoint_group": {}}})
	show.allow with input as test_facts.bound({"credentials": {"is_admin": true}, "existing": {"endpoint_group": {}}})
	show.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}, "existing": {"endpoint_group": {}}})
}

test_forbidden if {
	not show.allow with input as test_facts.bound({"credentials": {"roles": []}, "existing": {"endpoint_group": {}}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["reader"]}, "existing": {"endpoint_group": {}}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}, "existing": {"endpoint_group": {}}})
}
