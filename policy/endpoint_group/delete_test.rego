package test_endpoint_group_delete

import data.identity.endpoint_group.delete

test_allowed if {
	delete.allow with input as {"credentials": {"roles": ["admin"]}, "existing": {"endpoint_group": {}}}
	delete.allow with input as {"credentials": {"is_admin": true}, "existing": {"endpoint_group": {}}}
}

test_forbidden if {
	not delete.allow with input as {"credentials": {"roles": []}, "existing": {"endpoint_group": {}}}
	not delete.allow with input as {"credentials": {"roles": ["reader"]}, "existing": {"endpoint_group": {}}}
	not delete.allow with input as {"credentials": {"roles": ["manager"]}, "existing": {"endpoint_group": {}}}
}
