package test_system_user_role_check

import data.identity.system.user.role.check
import data.test_facts

test_allowed if {
	check.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	check.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
}

test_forbidden if {
	not check.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not check.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "foo"}})
	not check.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "system": "all"}})
	not check.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "non-all"}})
}
