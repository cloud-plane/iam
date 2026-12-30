package test_assignment_list

import data.test_facts

import data.identity.assignment.list

test_allowed if {
	list.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	list.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
	list.allow with input as test_facts.bound({
		"credentials": {"roles": ["admin"], "domain_id": "domain_a"},
		"target": {"assignment": {"domain_id": "domain_b"}},
	})

	list.allow with input as test_facts.bound({
		"credentials": {"roles": ["manager"], "domain_id": "domain_a"},
		"target": {"assignment": {"domain_id": "domain_a"}},
	})

	list.allow with input as test_facts.bound({
		"credentials": {"roles": ["manager"], "domain_id": "domain_a"},
		"target": {"assignment": {"domain_id": "domain_a"}},
	})
}

test_forbidden if {
	not list.allow with input as test_facts.bound({
		"credentials": {"roles": ["manager"], "domain_id": "domain_a"},
		"target": {"assignment": {"domain_id": "domain_b"}},
	})

	not list.allow with input as test_facts.bound({
		"credentials": {"roles": ["manager"], "domain_id": "domain_a"},
		"target": {},
	})
}

# A manager without a domain scope is not "scoped to its domain" through a null
# filter.
test_manager_null_domain_filter if {
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "project_id": "p1", "domain_id": null}, "target": {"assignment": {"domain_id": null}}})
}

# The real query carries the domain filter as `scope.domain.id`.
test_manager_with_api_query_key if {
	list.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "a"}, "target": {"assignment": {"scope.domain.id": "a"}}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "a"}, "target": {"assignment": {"scope.domain.id": "b"}}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "project_id": "p", "domain_id": null}, "target": {"assignment": {"scope.domain.id": null}}})
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "a"}, "target": {"assignment": {}}})
}

# The query drops the domain filter when a project is named too, so the domain
# filter proves nothing then.
test_manager_domain_filter_with_project_filter if {
	not list.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "a"}, "target": {"assignment": {"scope.domain.id": "a", "scope.project.id": "project-in-b"}}})
	list.allow with input as test_facts.bound({"credentials": {"roles": ["manager"], "domain_id": "a"}, "target": {"assignment": {"scope.domain.id": "a", "scope.project.id": null}}})
}
