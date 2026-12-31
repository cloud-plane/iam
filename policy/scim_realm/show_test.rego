package test_scim_realm_show

import data.identity.scim_realm.show
import data.test_facts

test_allowed if {
	show.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	show.allow with input as test_facts.bound({"credentials": {"roles": [], "is_admin": true}})
	show.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "existing": {"scim_realm": {"domain_id": "foo"}}})
}

test_forbidden if {
	not show.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "existing": {"scim_realm": {"domain_id": "foo1"}}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}, "existing": {"scim_realm": {"domain_id": "foo"}}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "foo"}, "existing": {"scim_realm": {"domain_id": "foo2"}}})
}
