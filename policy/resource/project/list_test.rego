package test_project_list

import data.identity.resource.project.list
import data.test_facts

test_allowed if {
	list.allow with input as test_facts.bound({"credentials": {"roles": [], "is_admin": true}})
	list.allow with input as test_facts.bound({"credentials": {"roles": ["admin"], "is_admin": true}})
	list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
	list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "foo"}, "target": {"project": {"domain_id": "foo"}}})
}

test_not_allowed if {
	not list.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["manager", "reader"], "domain_id": "foo"}, "target": {"project": {"domain_id": "bar"}}})
}

# An application reaches what its user reaches, `admin` included (ADR 0049
# section 9).
# An admin of a project is no global admin through a user's own access token.
test_user_access_token_admin_is_global_on_the_system_only if {
	creds := {"roles": ["admin", "reader"], "auth_type": "oauth2_access_token", "oauth2_scopes": ["openstack:api"], "project_id": "p1"}
	not list.allow with input as test_facts.bound({"credentials": creds, "target": {"project": {"domain_id": "bar"}}})
	list.allow with input as test_facts.bound({"credentials": object.union(creds, {"system": "all", "project_id": null}), "target": {"project": {"domain_id": "bar"}}})
}
