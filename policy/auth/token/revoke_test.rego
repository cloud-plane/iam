package test_auth_token_revoke

import data.identity.auth.token.revoke
import data.test_facts

test_allowed if {
	revoke.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	revoke.allow with input as test_facts.bound({"credentials": {"user_id": "foo"}, "existing": {"token": {"user": {"id": "foo"}}}})
}

test_forbidden if {
	not revoke.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all", "user_id": "foo"}, "existing": {"token": {"user": {"id": "bar"}}}})
	not revoke.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "user_id": "foo"}, "existing": {"token": {"user": {"id": "bar"}}}})
	not revoke.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "user_id": "foo"}, "existing": {"token": {"user": {"id": "bar"}}}})
	not revoke.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "user_id": "foo"}, "existing": {"token": {"user": {"id": "bar"}}}})
}
