package test_token_restriction_delete

import data.identity.token.token_restriction.delete
import data.test_facts

test_allowed if {
	delete.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	delete.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain"}, "existing": {"restriction": {"domain_id": "domain"}}})
	delete.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain", "user_id": "uid"}, "existing": {"restriction": {"domain_id": "domain", "user_id": "uid"}}})
	delete.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain", "user_id": "uid"}, "existing": {"restriction": {"domain_id": "domain", "user_id": "uid2"}}})
	delete.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "domain_id": "domain", "user_id": "uid"}, "existing": {"restriction": {"domain_id": "domain", "user_id": "uid"}}})
}

test_forbidden if {
	not delete.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not delete.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "domain"}, "existing": {"restriction": {"domain_id": "other_domain"}}})
	not delete.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "domain_id": "domain"}, "existing": {"restriction": {"domain_id": "other_domain"}}})
	not delete.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain"}, "existing": {"restriction": {"domain_id": "other_domain"}}})
	not delete.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "domain_id": "domain", "user_id": "uid1"}, "existing": {"restriction": {"domain_id": "domain", "user_id": "uid2"}}})
}
