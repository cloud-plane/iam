package test_project_group_role_revoke

import data.identity.project.group.role.revoke
import data.test_facts

test_allowed if {
	revoke.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	revoke.allow with input as test_facts.bound({"credentials": {"roles": [], "is_admin": true}})
	revoke.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "target": {"project": {"domain_id": "foo"}, "group": {"domain_id": "foo"}, "role": {"domain_id": null, "name": "member"}}})
	revoke.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "target": {"project": {"domain_id": "foo"}, "group": {"domain_id": "foo"}, "role": {"domain_id": "foo", "name": "member"}}})
	revoke.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "target": {"project": {"domain_id": "foo"}, "group": {"domain_id": "foo"}, "role": {"domain_id": null, "name": "reader"}}})
	revoke.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "target": {"project": {"domain_id": "foo"}, "group": {"domain_id": "foo"}, "role": {"domain_id": null, "name": "manager"}}})
}

test_forbidden if {
	not revoke.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not revoke.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
	not revoke.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "domain_id": "foo"}, "target": {"project": {"domain_id": "foo"}, "group": {"domain_id": "foo"}, "role": {"domain_id": "foo", "name": "member"}}})
	not revoke.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "target": {"project": {"domain_id": "foo1"}, "group": {"domain_id": "foo"}, "role": {"domain_id": "foo", "name": "member"}}})
	not revoke.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "target": {"project": {"domain_id": "foo"}, "group": {"domain_id": "foo1"}, "role": {"domain_id": "foo", "name": "member"}}})
	not revoke.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "target": {"project": {"domain_id": "foo"}, "group": {"domain_id": "foo"}, "role": {"domain_id": "foo1", "name": "member"}}})
	not revoke.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "target": {"project": {"domain_id": "foo"}, "role": {"domain_id": "foo", "name": "member"}}})
	not revoke.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "target": {"project": {"domain_id": "foo"}, "group": {"domain_id": "foo"}, "role": {"domain_id": "foo", "name": "admin"}}})
	not revoke.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "target": {"project": {"domain_id": "foo"}, "group": {"domain_id": "foo"}, "role": {"domain_id": null, "name": "service"}}})
}
