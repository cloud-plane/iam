package test_passkey_register_finish

import data.identity.user.passkey.register.finish
import data.test_facts

test_allowed if {
	finish.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	finish.allow with input as test_facts.bound({"credentials": {"user_id": "foo"}, "target": {"id": "foo"}})
}

test_forbidden if {
	not finish.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain"}, "target": {"domain_id": "domain"}})
	not finish.allow with input as test_facts.bound({"credentials": {"roles": ["admin"], "revocation_stale": true}})
	not finish.allow with input as test_facts.bound({"credentials": {"user_id": "foo", "revocation_stale": true}, "target": {"id": "foo"}})
	not finish.allow with input as test_facts.bound({"credentials": {"user_id": "foo"}, "target": {"id": "bar"}})
}
