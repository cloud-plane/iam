package test_user_show

import data.test_facts

import data.identity.user.show

test_allowed if {
	show.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	show.allow with input as test_facts.bound({"credentials": {"roles": ["manager", "reader"], "domain_id": "foo"}, "existing": {"user": {"domain_id": "foo"}}})
}

test_forbidden if {
	not show.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "existing": {"user": {"domain_id": "foo1"}}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}, "existing": {"user": {"domain_id": "foo"}}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "foo"}, "existing": {"user": {"domain_id": "foo2"}}})
}

test_system_reader_shows_any_domain if {
	show.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}, "existing": {"user": {"domain_id": "bar"}}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "system": "all"}, "existing": {"user": {"domain_id": "bar"}}})
}
