package test_user_update

import data.identity.user.update
import data.test_facts

test_allowed if {
	update.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "existing": {"user": {"domain_id": "foo"}}, "target": {"user": {"name": "new_name"}}})
}

test_forbidden if {
	not update.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "existing": {"user": {"domain_id": "foo1"}}, "target": {"user": {"name": "new_name"}}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}, "existing": {"user": {"domain_id": "foo"}}, "target": {"user": {"name": "new_name"}}})
	not update.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "foo"}, "existing": {"user": {"domain_id": "foo"}}, "target": {"user": {"name": "new_name"}}})
}

# An application needs `openstack:account` to update the caller's own record
# (ADR 0049 section 9).
test_user_access_token_self_update_needs_account_access if {
	app := {"auth_type": "oauth2_access_token", "oauth2_scopes": ["openstack:api"], "roles": ["admin"], "system": "all", "user_id": "u"}
	account := object.union(app, {"oauth2_scopes": ["openstack:api", "openstack:account"]})
	own := {"existing": {"user": {"id": "u"}}, "target": {"user": {"name": "new_name"}}}
	not update.allow with input as test_facts.bound(object.union(own, {"credentials": app}))
	update.allow with input as test_facts.bound(object.union(own, {"credentials": account}))
	update.allow with input as test_facts.bound(object.union(own, {"credentials": {"roles": ["admin"], "user_id": "u"}}))

	# Another user's record.
	update.allow with input as test_facts.bound({"credentials": app, "existing": {"user": {"id": "other"}}, "target": {"user": {"name": "new_name"}}})
}
