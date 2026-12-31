package test_token_restriction_create

import data.identity.token.token_restriction.create
import data.test_facts

test_allowed if {
	create.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain"}, "target": {"restriction": {"domain_id": "domain"}}})
	create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain", "user_id": "uid"}, "target": {"restriction": {"domain_id": "domain", "user_id": "uid"}}})
	create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain", "user_id": "uid"}, "target": {"restriction": {"domain_id": "domain", "user_id": "uid2"}}})
	create.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "domain_id": "domain", "user_id": "uid"}, "target": {"restriction": {"domain_id": "domain", "user_id": "uid"}}})
}

test_forbidden if {
	not create.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "domain"}, "target": {"restriction": {"domain_id": "other_domain"}}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "domain_id": "domain"}, "target": {"restriction": {"domain_id": "other_domain"}}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain"}, "target": {"restriction": {"domain_id": "other_domain"}}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "domain_id": "domain", "user_id": "uid"}, "target": {"restriction": {"domain_id": "other_domain", "user_id": "uid"}}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "domain_id": "domain", "user_id": "uid1"}, "target": {"restriction": {"domain_id": "domain", "user_id": "uid2"}}})
}
