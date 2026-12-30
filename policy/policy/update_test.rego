package test_policy_update

import data.identity.policy.update
import data.test_facts

test_allowed if {
	update.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	update.allow with input as test_facts.bound({"credentials": {"is_admin": true}})
}

test_forbidden if {
	not update.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["member"]}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}})
}

test_target_content_does_not_grant if {
	not update.allow with input as test_facts.bound({
		"credentials": {"roles": ["member"]},
		"target": {"policy": {"id": "pid", "type": "text/plain"}},
		"existing": {"policy": {"id": "pid", "type": "application/json"}},
	})
}
