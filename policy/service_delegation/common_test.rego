# A service acting under a service grant or on-behalf-of token reaches reads
# only, whatever roles the delegation carries (ADR 0036 section 8.1).
package test_service_delegation

import data.identity.user.application_credential.create as application_credential_create
import data.identity.user.create as user_create
import data.identity.user.show as user_show
import data.test_facts

case(auth_type) := {
	"credentials": {"auth_type": auth_type, "roles": ["admin"], "is_admin": true, "user_id": "u"},
	"target": {"user": {"domain_id": "d"}, "user_id": "u", "application_credential": {"user_id": "u"}},
	"existing": {"user": {"id": "u", "domain_id": "d"}},
}

test_writes_are_refused_to_services if {
	every auth_type in ["service_grant", "on_behalf_of"] {
		not user_create.allow with input as test_facts.bound(case(auth_type))
		not application_credential_create.allow with input as test_facts.bound(case(auth_type))
	}
}

test_reads_are_open_to_services if {
	every auth_type in ["service_grant", "on_behalf_of"] {
		user_show.allow with input as test_facts.bound(case(auth_type))
	}
}

test_other_callers_write if {
	user_create.allow with input as test_facts.bound(case("password"))
}

reason := {"msg": "service delegation tokens are limited to read operations."}

test_refused_services_learn_why if {
	every auth_type in ["service_grant", "on_behalf_of"] {
		reason in user_create.violation with input as test_facts.bound(case(auth_type))
		reason in application_credential_create.violation with input as test_facts.bound(case(auth_type))
	}
}

test_other_callers_get_no_delegation_reason if {
	not reason in user_create.violation with input as test_facts.bound(case("password"))
}
