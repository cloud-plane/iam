package test_domain_show

import data.identity.resource.domain.show
import data.test_facts

test_allowed if {
	show.allow with input as test_facts.bound({"credentials": {"roles": [], "is_admin": true}})
	show.allow with input as test_facts.bound({"credentials": {"roles": ["admin"], "is_admin": true}})
	show.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
}

test_not_allowed if {
	show.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "foo"}, "existing": {"domain": {"id": "foo"}}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "domain_id": "foo"}})
}

# A project-scoped caller (no admin/reader/manager role) can view the domain
# their own project belongs to, but not an unrelated one.
test_own_project_domain if {
	show.allow with input as test_facts.bound({"credentials": {"roles": [], "project_domain_id": "foo"}, "existing": {"domain": {"id": "foo"}}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": [], "project_domain_id": "foo"}, "existing": {"domain": {"id": "bar"}}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": []}, "existing": {"domain": {"id": "foo"}}})
}
