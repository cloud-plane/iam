package test_domain_create

import data.identity.resource.domain.create
import data.test_facts

test_admin_allowed if {
	create.allow with input as test_facts.bound({"credentials": {"roles": [], "is_admin": true}})
	create.allow with input as test_facts.bound({"credentials": {"roles": ["admin"], "is_admin": true}})
}

test_non_admin_forbidden if {
	not create.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["reader"]}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}})
}
