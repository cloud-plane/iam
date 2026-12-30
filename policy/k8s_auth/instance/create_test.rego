package test_k8s_auth_instance_create

import data.identity.k8s_auth.instance.create
import data.test_facts

test_allowed if {
	create.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain"}, "target": {"instance": {"domain_id": "domain"}}})
	create.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}, "target": {"instance": {"domain_id": null}}})
}

test_forbidden if {
	not create.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "domain"}, "target": {"instance": {"domain_id": "domain"}}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain"}, "target": {"instance": {"domain_id": "other_domain"}}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain"}, "target": {"instance": {"domain_id": null}}})
}
