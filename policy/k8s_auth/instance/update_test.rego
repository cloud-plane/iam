package test_k8s_auth_instance_update

import data.identity.k8s_auth.instance.update
import data.test_facts

test_allowed if {
	update.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain"}, "target": {"instance": {"domain_id": "domain"}}})
	update.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}, "target": {"instance": {"domain_id": null}}})
}

test_forbidden if {
	not update.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "domain"}, "target": {"instance": {"domain_id": "domain"}}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain"}, "target": {"instance": {"domain_id": "other_domain"}}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain"}, "target": {"instance": {"domain_id": null}}})
}
