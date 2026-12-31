package test_system_user_role_list

import data.identity.system.user.role.list
import data.test_facts

test_allowed if {
	list.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
}

test_forbidden if {
	not list.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "foo"}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "system": "all"}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "non-all"}})
}
