package test_oauth2_key_rotate_signing_key

import data.identity.oauth2.key.rotate_signing_key
import data.test_facts

test_allowed if {
	rotate_signing_key.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	rotate_signing_key.allow with input as test_facts.bound({"credentials": {"roles": [], "is_admin": true}})
}

test_forbidden if {
	not rotate_signing_key.allow with input as test_facts.bound({"credentials": {"roles": []}})
	not rotate_signing_key.allow with input as test_facts.bound({"credentials": {"roles": ["manager"]}})
	not rotate_signing_key.allow with input as test_facts.bound({"credentials": {"roles": ["reader"]}})
}
