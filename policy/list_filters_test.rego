package test_list_filters

import data.common.list_filters
import data.test_facts

held(system, global) := {"systems": {"all": system}, "domains": {}, "projects": {}, "anywhere": global, "global": global}

creds := {"user_domain_id": "d1", "is_admin": false}

query(domain) := {"thing": {"domain_id": domain}}

test_system_reader_sets_nothing if {
	list_filters.own_domain("thing") == {} with input as test_facts.bound({"credentials": creds, "facts": held(["reader"], ["reader"]), "target": query(null)})
}

test_admin_sets_nothing if {
	list_filters.own_domain("thing") == {} with input as test_facts.bound({"credentials": {"is_admin": true, "user_domain_id": "d1"}, "target": query(null)})
	list_filters.own_domain("thing") == {} with input as test_facts.bound({"credentials": creds, "facts": held([], ["admin"]), "target": query(null)})
}

test_domain_reader_is_limited_to_the_own_domain if {
	list_filters.own_domain("thing") == {"domain_id": "d1"} with input as test_facts.bound({"credentials": creds, "facts": held([], ["reader"]), "target": query(null)})
}

# A domain named in the query is judged by `allow`, not rewritten here.
test_named_domain_is_left_as_asked if {
	list_filters.own_domain("thing") == {} with input as test_facts.bound({"credentials": creds, "facts": held([], ["reader"]), "target": query("d2")})
}

# Without a domain of the caller nothing is set, so the handler limits the
# listing to nothing wider than its own default.
test_caller_without_domain_sets_nothing if {
	not list_filters.own_domain("thing") with input as test_facts.bound({"credentials": {"is_admin": false}, "facts": held([], []), "target": query(null)})
}
