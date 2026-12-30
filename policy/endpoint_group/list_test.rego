package test_endpoint_group_list

import data.identity.endpoint_group.list

test_allowed if {
	list.allow with input as {"credentials": {"roles": ["admin"]}, "target": {"endpoint_group": {}}}
	list.allow with input as {"credentials": {"is_admin": true}, "target": {"endpoint_group": {}}}
	list.allow with input as {"credentials": {"roles": ["reader"], "system": "all"}, "target": {"endpoint_group": {}}}
}

test_forbidden if {
	not list.allow with input as {"credentials": {"roles": []}, "target": {"endpoint_group": {}}}
	not list.allow with input as {"credentials": {"roles": ["reader"]}, "target": {"endpoint_group": {}}}
	not list.allow with input as {"credentials": {"roles": ["manager"]}, "target": {"endpoint_group": {}}}
}
