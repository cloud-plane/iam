package test_endpoint_group_update

import data.identity.endpoint_group.update

test_allowed if {
	update.allow with input as {"credentials": {"roles": ["admin"]}, "existing": {"endpoint_group": {}}, "target": {"endpoint_group": {}}}
	update.allow with input as {"credentials": {"is_admin": true}, "existing": {"endpoint_group": {}}, "target": {"endpoint_group": {}}}
}

test_forbidden if {
	not update.allow with input as {"credentials": {"roles": []}, "existing": {"endpoint_group": {}}, "target": {"endpoint_group": {}}}
	not update.allow with input as {"credentials": {"roles": ["reader"]}, "existing": {"endpoint_group": {}}, "target": {"endpoint_group": {}}}
	not update.allow with input as {"credentials": {"roles": ["manager"]}, "existing": {"endpoint_group": {}}, "target": {"endpoint_group": {}}}
}
