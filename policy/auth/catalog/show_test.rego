package test_auth_catalog_show

import data.identity.auth.catalog.show

test_allowed if {
	show.allow with input as {"credentials": {"roles": ["admin"]}}
	show.allow with input as {"credentials": {"roles": []}}
	show.allow with input as {"credentials": {"roles": ["reader"]}}
	show.allow with input as {"credentials": {"roles": ["member"], "auth_type": "service_grant", "is_delegated": true}}
	show.allow with input as {"credentials": {"roles": ["member"], "auth_type": "on_behalf_of", "is_delegated": true}}
}
