package test_grant

import data.common.grant

on(systems) := {"facts": {"systems": systems, "domains": {}, "projects": {}, "anywhere": [], "global": []}}

test_system_is_the_whole_system if {
	grant.system("reader") with input as on({"all": ["reader"]})
	grant.system_any with input as on({"all": ["reader"]})
}

test_role_on_a_named_system_is_not_the_whole_system if {
	not grant.system("admin") with input as on({"foo": ["admin"]})
	not grant.system_any with input as on({"foo": ["admin"]})
}

test_role_on_a_named_system_counts_there_only if {
	grant.system_of("admin", "foo") with input as on({"foo": ["admin"]})
	not grant.system_of("admin", "bar") with input as on({"foo": ["admin"]})
}

test_the_whole_system_covers_a_named_one if {
	grant.system_of("reader", "foo") with input as on({"all": ["reader"]})
}
