package test_k8s_auth_instance_list

import data.identity.k8s_auth.instance.list
import data.test_facts

test_allowed if {
	list.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "domain"}, "target": {"instance": {"domain_id": "domain"}}})
	list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "domain"}, "target": {"instance": {"domain_id": null}}})
}

test_forbidden if {
	not list.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "domain"}, "target": {"instance": {"domain_id": "other_domain"}}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "domain_id": "domain"}, "target": {"instance": {"domain_id": "other_domain"}}})
}
