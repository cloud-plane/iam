package test_registered_limit_show

import data.identity.registered_limit.show
import data.test_facts

test_allowed if {
	show.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	show.allow with input as test_facts.bound({"credentials": {"is_admin": true}})
	show.allow with input as test_facts.bound({"credentials": {"roles": ["reader"], "system": "all"}})
	show.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "project_id": "p1"}})
	show.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "domain_id": "d1"}})
}

test_forbidden if {
	not show.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["reader"]}})
	not show.allow with input as test_facts.bound({"credentials": {"roles": ["member"], "system": null, "project_id": null, "domain_id": null}})
}
