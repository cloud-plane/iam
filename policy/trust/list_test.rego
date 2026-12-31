package test_trust_list

import data.identity.trust.list
import data.test_facts

test_allowed if {
	list.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}, "target": {"trust": {}}})
	list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}, "target": {"trust": {}}})
	list.allow with input as test_facts.bound({"credentials": {"roles": ["member"]}, "target": {"trust": {}}})
}

test_allowed_own_filter if {
	list.allow with input as test_facts.bound({"credentials": {"roles": [], "user_id": "u1"}, "target": {"trust": {"trustor_user_id": "u1"}}})
	list.allow with input as test_facts.bound({"credentials": {"roles": [], "user_id": "u1"}, "target": {"trust": {"trustee_user_id": "u1"}}})
}

test_forbidden_other_filter if {
	not list.allow with input as test_facts.bound({"credentials": {"roles": [], "user_id": "u1"}, "target": {"trust": {"trustor_user_id": "u2"}}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": [], "user_id": "u1"}, "target": {"trust": {}}})
}

test_forbidden if {
	not list.allow with input as test_facts.bound({"credentials": {"roles": []}, "target": {"trust": {}}})
}
