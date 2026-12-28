package test_project_list

import data.identity.resource.project.list

test_allowed if {
	list.allow with input as {"credentials": {"roles": [], "is_admin": true}}
	list.allow with input as {"credentials": {"roles": ["admin"], "is_admin": true}}
	list.allow with input as {"credentials": {"roles": ["reader"], "system": "all"}}
	list.allow with input as {"credentials": {"roles": ["reader"], "domain_id": "foo"}, "target": {"project": {"domain_id": "foo"}}}
}

test_not_allowed if {
	not list.allow with input as {"credentials": {"roles": []}}
	not list.allow with input as {"credentials": {"roles": ["manager"]}}
	not list.allow with input as {"credentials": {"roles": ["manager", "reader"], "domain_id": "foo"}, "target": {"project": {"domain_id": "bar"}}}
}

# The `admin` role name alone gives a user's own OAuth2 access token nothing
# beyond its bound target.
test_user_access_token_admin_bound_to_target if {
	creds := {"roles": ["admin", "reader"], "auth_type": "oauth2_access_token"}
	foreign := {"project": {"domain_id": "bar"}}
	not list.allow with input as {"credentials": object.union(creds, {"project_id": "p1"}), "target": foreign}
	not list.allow with input as {"credentials": object.union(creds, {"domain_id": "foo"}), "target": foreign}
	not list.allow with input as {"credentials": object.union(creds, {"domain_id": "foo"}), "target": {"project": {}}}
	list.allow with input as {"credentials": object.union(creds, {"domain_id": "bar"}), "target": foreign}
	list.allow with input as {"credentials": object.union(creds, {"system": "all"}), "target": {"project": {}}}

	# Other credentials keep the reach of `admin`.
	list.allow with input as {"credentials": {"roles": ["admin"], "auth_type": "password", "project_id": "p1"}, "target": foreign}
}
