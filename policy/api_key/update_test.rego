package test_api_key_update

import data.identity.api_key.update
import data.test_facts

test_allowed if {
	update.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	update.allow with input as test_facts.bound({"credentials": {"roles": [], "is_admin": true}})
	update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "existing": {"api_key": {"domain_id": "foo"}}})
}

test_forbidden if {
	not update.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "existing": {"api_key": {"domain_id": "foo1"}}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}, "existing": {"api_key": {"domain_id": "foo"}}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "foo"}, "existing": {"api_key": {"domain_id": "foo"}}})
}
