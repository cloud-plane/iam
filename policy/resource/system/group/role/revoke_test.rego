package test_system_group_role_revoke

import data.identity.system.group.role.revoke
import data.test_facts

test_allowed if {
	revoke.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
}

test_forbidden if {
	not revoke.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not revoke.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
	not revoke.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "system": "all"}})
	not revoke.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "system": "all"}})
}
