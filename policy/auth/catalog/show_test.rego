package test_auth_catalog_show

import data.identity.auth.catalog.show
import data.test_facts

test_allowed if {
	show.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	show.allow with input as test_facts.bound({"credentials": {"roles": []}})
	show.allow with input as test_facts.bound({"credentials": {"roles": ["reader"]}})
	show.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "auth_type": "service_grant", "is_delegated": true}})
	show.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "auth_type": "on_behalf_of", "is_delegated": true}})
}
