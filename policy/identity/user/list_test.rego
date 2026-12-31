package test_user_list

import data.identity.user.list
import data.test_facts

none := {"systems": {}, "domains": {}, "projects": {}, "anywhere": [], "global": []}

system_reader := {"systems": {"all": ["reader"]}, "domains": {}, "projects": {}, "anywhere": ["reader"], "global": ["reader"]}

reader_of_d1 := {"systems": {}, "domains": {"d1": ["reader"]}, "projects": {}, "anywhere": [], "global": []}

# A project administrator with a scope-less token: nothing held where the
# query points.
project_admin := {"systems": {}, "domains": {}, "projects": {}, "anywhere": [], "global": []}

# A token scoped to a project keeps its roles on every resource.
scoped_admin := {"systems": {}, "domains": {}, "projects": {"p": ["admin"]}, "anywhere": ["admin"], "global": ["admin"]}

scoped_reader := {"systems": {}, "domains": {}, "projects": {"p": ["reader"]}, "anywhere": ["reader"], "global": ["reader"]}

allowed(facts, creds, query) if {
	list.allow with input as test_facts.bound({"credentials": creds, "facts": facts, "target": {"user": query}})
}

test_system_reader_lists_everything_and_one_domain if {
	allowed(system_reader, {}, {})
	allowed(system_reader, {}, {"domain_id": "d1"})
}

test_domain_reader_lists_its_domain_only if {
	allowed(reader_of_d1, {}, {"domain_id": "d1"})
	not allowed(reader_of_d1, {}, {"domain_id": "d2"})
	not allowed(reader_of_d1, {}, {})
}

test_global_query_needs_the_system if {
	not allowed(project_admin, {}, {})
	not allowed(project_admin, {}, {"domain_id": "d1"})
	not allowed(none, {}, {})
}

test_scoped_tokens_as_before if {
	allowed(scoped_admin, {"project_id": "p"}, {})
	allowed(scoped_admin, {"project_id": "p"}, {"domain_id": "d1"})
	not allowed(scoped_reader, {"project_id": "p"}, {"domain_id": "d1"})
	allowed(reader_of_d1, {"domain_id": "d1"}, {"domain_id": "d1"})
	allowed(none, {"is_admin": true}, {})
}

test_domain_manager_refusal_is_explained if {
	facts := {"systems": {}, "domains": {"d1": ["manager"]}, "projects": {}, "anywhere": ["manager"], "global": []}
	msgs := {v.msg | some v in list.violation} with input as test_facts.bound({
		"credentials": {"domain_id": "d1"},
		"facts": facts,
		"target": {"user": {"domain_id": "d2"}},
	})
	msgs == {"listing users in domain different to the domain scope requires `admin` role."}
}
