package test_system_group_role_grant

import data.identity.system.group.role.grant
import data.test_facts

test_allowed if {
	grant.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
}

test_forbidden if {
	not grant.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not grant.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
	not grant.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "system": "all"}})
	not grant.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "system": "all"}})
}
