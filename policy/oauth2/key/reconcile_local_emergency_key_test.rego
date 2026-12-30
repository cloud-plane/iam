package test_oauth2_key_reconcile_local_emergency_key

import data.identity.oauth2.key.reconcile_local_emergency_key
import data.test_facts

test_allowed if {
	reconcile_local_emergency_key.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	reconcile_local_emergency_key.allow with input as test_facts.bound({"credentials": {"roles": [], "is_admin": true}})
}

test_forbidden if {
	not reconcile_local_emergency_key.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not reconcile_local_emergency_key.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}})
}
