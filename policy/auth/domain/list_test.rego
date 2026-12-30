package test_auth_domain_list

import data.identity.auth.domain.list

test_allowed if {
	list.allow with input as {"credentials": {"roles": ["admin"]}}
	list.allow with input as {"credentials": {"roles": ["reader"], "system": "all"}}
	list.allow with input as {"credentials": {"roles": []}}
	list.allow with input as {"credentials": {"roles": ["reader"]}}
}
