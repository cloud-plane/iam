package test_identity_provider_update

import data.identity.federation.identity_provider.update
import data.test_facts

test_allowed if {
	update.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain"}, "target": {"identity_provider": {"domain_id": "domain"}}})
	update.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}, "target": {"identity_provider": {"domain_id": null}}})
}

test_forbidden if {
	not update.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "domain"}, "target": {"identity_provider": {"domain_id": "domain"}}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain"}, "target": {"identity_provider": {"domain_id": "other_domain"}}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain"}, "target": {"identity_provider": {"domain_id": null}}})
}
