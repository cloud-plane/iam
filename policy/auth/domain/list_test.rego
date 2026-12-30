package test_auth_domain_list

import data.identity.auth.domain.list
import data.test_facts

test_allowed if {
	list.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
	list.allow with input as test_facts.bound({"credentials": {"roles": []}})
	list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"]}})
}
