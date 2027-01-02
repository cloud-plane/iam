package test_role_show

import data.identity.role.show
import data.test_facts

test_allowed if {
	show.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	show.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain_a"}, "existing": {"role": {"domain_id": "domain_a"}}})
}

test_forbidden if {
	not show.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "domain"}, "existing": {"role": {"domain_id": "other_domain"}}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "domain"}, "existing": {"role": {"domain_id": "other_domain"}}})
}

# A scope-less token holds the role on its target only, not on every resource.
targeted(roles) := {
	"credentials": {},
	"facts": test_facts.facts({"roles": roles, "domain_id": "d", "auth_type": "oauth2_access_token"}),
	"existing": {"role": {"domain_id": null, "name": "member"}},
}

test_global_role_shown_to_targeted_manager if {
	show.allow with input as targeted(["manager"])
}

test_global_role_refused_without_manager if {
	not show.allow with input as targeted(["member", "reader"])
}
