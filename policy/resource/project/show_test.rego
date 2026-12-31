package test_project_show

import data.identity.resource.project.show
import data.test_facts

test_allowed if {
	show.allow with input as test_facts.bound({"credentials": {"roles": [], "is_admin": true}})
	show.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	show.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
	show.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "foo"}, "existing": {"project": {"domain_id": "foo"}}})
}

test_own_project_allowed if {
	show.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "project_id": "p1"}, "existing": {"project": {"id": "p1", "domain_id": "foo"}}})
	show.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "project_id": "p1", "is_delegated": true, "delegated_project_id": "p1"}, "existing": {"project": {"id": "p1", "domain_id": "foo"}}})
}

test_own_project_not_allowed if {
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "project_id": "p1"}, "existing": {"project": {"id": "p2", "domain_id": "foo"}}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["member"]}, "existing": {"project": {"id": "p1", "domain_id": "foo"}}})

	# Delegation bound to another project than the token scope.
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "project_id": "p1", "is_delegated": true, "delegated_project_id": "p2"}, "existing": {"project": {"id": "p1", "domain_id": "foo"}}})

	# A domain reader does not gain access through a null domain.
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "foo"}, "existing": {"project": {"id": "p2", "domain_id": null}}})
}

test_not_allowed if {
	not show.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "foo"}, "existing": {"project": {"domain_id": "bar"}}})
}

# Hierarchy relatives (parents/subtree) are checked one by one with the same
# policy, each relative being passed as `existing.project`.
test_hierarchy_relatives_filtered_per_item if {
	creds := {"roles": ["reader"], "domain_id": "foo"}
	show.allow with input as test_facts.bound({"credentials": creds, "existing": {"project": {"id": "p1", "domain_id": "foo", "parent_id": "foo"}}})
	show.allow with input as test_facts.bound({"credentials": creds, "existing": {"project": {"id": "p2", "domain_id": "foo", "parent_id": "p1"}}})
	not show.allow with input as test_facts.bound({"credentials": creds, "existing": {"project": {"id": "foo", "domain_id": "<<keystone.domain.root>>"}}})
	not show.allow with input as test_facts.bound({"credentials": creds, "existing": {"project": {"id": "other", "domain_id": "bar", "parent_id": "bar"}}})
}

test_hierarchy_relatives_system_reader_sees_all if {
	creds := {"roles": ["reader"], "system": "all"}
	show.allow with input as test_facts.bound({"credentials": creds, "existing": {"project": {"id": "foo", "domain_id": "<<keystone.domain.root>>"}}})
	show.allow with input as test_facts.bound({"credentials": creds, "existing": {"project": {"id": "p1", "domain_id": "bar"}}})
}

# An application reaches what its user reaches, `admin` included (ADR 0049
# section 9).
# An admin of a project is no global admin through a user's own access token:
# only a role on the system counts on every resource.
test_user_access_token_admin_is_global_on_the_system_only if {
	creds := {"roles": ["admin", "reader"], "auth_type": "oauth2_access_token", "oauth2_scopes": ["openstack:api"], "project_id": "p1"}
	not show.allow with input as test_facts.bound({"credentials": creds, "existing": {"project": {"id": "p2", "domain_id": "bar"}}})
	show.allow with input as test_facts.bound({"credentials": object.union(creds, {"system": "all", "project_id": null}), "existing": {"project": {"id": "p2", "domain_id": "bar"}}})
}
