package test_vendordata_create

import data.identity.vendordata.create
import data.test_facts

test_allowed if {
	create.allow with input as test_facts.bound({"credentials": {"roles": ["service"]}})
	create.allow with input as test_facts.bound({"credentials": {"roles": [], "is_admin": true}})
}

test_forbidden if {
	not create.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["reader"]}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}})
}
