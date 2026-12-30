package test_ec2tokens_validate

import data.identity.ec2tokens.validate
import data.test_facts

test_allowed if {
	validate.allow with input as test_facts.bound({"credentials": {"roles": ["admin"]}})
	validate.allow with input as test_facts.bound({"credentials": {"roles": ["service"]}})
}

test_forbidden if {
	not validate.allow with input as test_facts.bound({"credentials": {"roles": ["member"]}})
	not validate.allow with input as test_facts.bound({"credentials": {"roles": []}})
}
