package test_endpoint_show

import data.identity.endpoint.show
import data.test_facts

test_allowed if {
	show.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	show.allow with input as test_facts.bound({"credentials": {"is_admin": true}})
	show.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
}

test_forbidden if {
	not show.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["reader"]}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "domain"}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}})
}
