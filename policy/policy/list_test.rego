package test_policy_list

import data.identity.policy.list
import data.test_facts

test_allowed if {
	list.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	list.allow with input as test_facts.bound({"credentials": {"is_admin": true}})
	list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
}

test_forbidden if {
	not list.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"]}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "domain"}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["member"]}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}})
}

# The decision must not depend on the target document at all: a caller who is
# not admin/system-reader stays denied whatever the query carries.
test_target_content_does_not_grant if {
	not list.allow with input as test_facts.bound({
		"credentials": {"roles": ["member"]},
		"target": {"policy": {"id": null, "type": "application/json"}},
	})
}
