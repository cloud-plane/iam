package test_scim_group_create

import data.identity.scim.group.create
import data.test_facts

test_allowed if {
	create.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	create.allow with input as test_facts.bound({"credentials": {"roles": [], "is_admin": true}})
	create.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "target": {"group": {"domain_id": "foo"}}})
	create.allow with input as test_facts.bound({"credentials": {"roles": ["scim_provisioner"], "domain_id": "foo"}, "target": {"group": {"domain_id": "foo"}}})
}

test_forbidden if {
	not create.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["scim_provisioner"], "domain_id": "foo"}, "target": {"group": {"domain_id": "foo1"}}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["scim_provisioner"]}, "target": {"group": {"domain_id": "foo"}}})
	not create.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "foo"}, "target": {"group": {"domain_id": "foo"}}})
}
