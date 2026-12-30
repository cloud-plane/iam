package test_project_delete

import data.test_facts

import data.identity.resource.project.delete

test_allowed if {
	delete.allow with input as test_facts.bound({"credentials": {"roles": [], "is_admin": true}})
	delete.allow with input as test_facts.bound({"credentials": {"roles": ["admin"], "is_admin": true}})
	delete.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "existing": {"project": {"domain_id": "foo"}}})
}

test_not_allowed if {
	not delete.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not delete.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "foo"}})
}
