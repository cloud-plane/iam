package test_auth_token_show

import data.identity.auth.token.show
import data.test_facts

test_allowed if {
	show.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	show.allow with input as test_facts.bound({"credentials": {"roles": ["service"]}})
	show.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
	show.allow with input as test_facts.bound({"credentials": {"user_id": "foo"}, "existing": {"token": {"user": {"id": "foo"}}}})
	show.allow with input as test_facts.bound({"credentials": {"roles": ["admin"], "user_id": "foo"}, "existing": {"token": {"user": {"id": "bar"}}}})
}

test_forbidden if {
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "not_all"}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "user_id": "foo"}, "existing": {"token": {"user": {"id": "bar"}}}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "user_id": "foo"}, "existing": {"token": {"user": {"id": "bar"}}}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "user_id": "foo"}, "existing": {"token": {"user": {"id": "bar"}}}})
}
