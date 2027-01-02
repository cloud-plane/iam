# A scope-less token names no domain in its credentials: the violations have
# to follow the roles it holds, as `allow` does.
package test_assignment_violation

import data.identity.domain.group.role.check as domain_group_check
import data.identity.domain.group.role.grant as domain_group_grant
import data.identity.domain.group.role.list as domain_group_list
import data.identity.domain.group.role.revoke as domain_group_revoke
import data.identity.domain.user.role.check as domain_user_check
import data.identity.domain.user.role.grant as domain_user_grant
import data.identity.domain.user.role.list as domain_user_list
import data.identity.domain.user.role.revoke as domain_user_revoke
import data.identity.project.group.role.check as project_group_check
import data.identity.project.group.role.grant as project_group_grant
import data.identity.project.group.role.list as project_group_list
import data.identity.project.group.role.revoke as project_group_revoke
import data.identity.project.user.role.check as project_user_check
import data.identity.project.user.role.grant as project_user_grant
import data.identity.project.user.role.list as project_user_list
import data.identity.project.user.role.revoke as project_user_revoke
import data.test_facts

held := test_facts.facts({
	"roles": ["manager", "member", "reader"],
	"domain_id": "d",
	"auth_type": "oauth2_access_token",
})

request(role) := {
	"credentials": {},
	"facts": held,
	"target": resources(role),
	"existing": resources(role),
}

resources(role) := {
	"domain": {"id": "d"},
	"project": {"domain_id": "d"},
	"user": {"domain_id": "d"},
	"group": {"domain_id": "d"},
	"role": {"domain_id": null, "name": role},
}

test_allowed_without_violation_domain_user_grant if {
	domain_user_grant.allow with input as request("member")
	count(domain_user_grant.violation) == 0 with input as request("member")
}

test_allowed_without_violation_domain_user_revoke if {
	domain_user_revoke.allow with input as request("member")
	count(domain_user_revoke.violation) == 0 with input as request("member")
}

test_allowed_without_violation_domain_user_check if {
	domain_user_check.allow with input as request("member")
	count(domain_user_check.violation) == 0 with input as request("member")
}

test_allowed_without_violation_domain_user_list if {
	domain_user_list.allow with input as request("member")
	count(domain_user_list.violation) == 0 with input as request("member")
}

test_refused_role_is_the_only_violation_domain_user_grant if {
	not domain_user_grant.allow with input as request("admin")
	fields := {v.field | some v in domain_user_grant.violation} with input as request("admin")
	fields == {"role"}
}

test_refused_role_is_the_only_violation_domain_user_revoke if {
	not domain_user_revoke.allow with input as request("admin")
	fields := {v.field | some v in domain_user_revoke.violation} with input as request("admin")
	fields == {"role"}
}

test_allowed_without_violation_domain_group_grant if {
	domain_group_grant.allow with input as request("member")
	count(domain_group_grant.violation) == 0 with input as request("member")
}

test_allowed_without_violation_domain_group_revoke if {
	domain_group_revoke.allow with input as request("member")
	count(domain_group_revoke.violation) == 0 with input as request("member")
}

test_allowed_without_violation_domain_group_check if {
	domain_group_check.allow with input as request("member")
	count(domain_group_check.violation) == 0 with input as request("member")
}

test_allowed_without_violation_domain_group_list if {
	domain_group_list.allow with input as request("member")
	count(domain_group_list.violation) == 0 with input as request("member")
}

test_refused_role_is_the_only_violation_domain_group_grant if {
	not domain_group_grant.allow with input as request("admin")
	fields := {v.field | some v in domain_group_grant.violation} with input as request("admin")
	fields == {"role"}
}

test_refused_role_is_the_only_violation_domain_group_revoke if {
	not domain_group_revoke.allow with input as request("admin")
	fields := {v.field | some v in domain_group_revoke.violation} with input as request("admin")
	fields == {"role"}
}

test_allowed_without_violation_project_user_grant if {
	project_user_grant.allow with input as request("member")
	count(project_user_grant.violation) == 0 with input as request("member")
}

test_allowed_without_violation_project_user_revoke if {
	project_user_revoke.allow with input as request("member")
	count(project_user_revoke.violation) == 0 with input as request("member")
}

test_allowed_without_violation_project_user_check if {
	project_user_check.allow with input as request("member")
	count(project_user_check.violation) == 0 with input as request("member")
}

test_allowed_without_violation_project_user_list if {
	project_user_list.allow with input as request("member")
	count(project_user_list.violation) == 0 with input as request("member")
}

test_refused_role_is_the_only_violation_project_user_grant if {
	not project_user_grant.allow with input as request("admin")
	fields := {v.field | some v in project_user_grant.violation} with input as request("admin")
	fields == {"role"}
}

test_refused_role_is_the_only_violation_project_user_revoke if {
	not project_user_revoke.allow with input as request("admin")
	fields := {v.field | some v in project_user_revoke.violation} with input as request("admin")
	fields == {"role"}
}

test_allowed_without_violation_project_group_grant if {
	project_group_grant.allow with input as request("member")
	count(project_group_grant.violation) == 0 with input as request("member")
}

test_allowed_without_violation_project_group_revoke if {
	project_group_revoke.allow with input as request("member")
	count(project_group_revoke.violation) == 0 with input as request("member")
}

test_allowed_without_violation_project_group_check if {
	project_group_check.allow with input as request("member")
	count(project_group_check.violation) == 0 with input as request("member")
}

test_allowed_without_violation_project_group_list if {
	project_group_list.allow with input as request("member")
	count(project_group_list.violation) == 0 with input as request("member")
}

test_refused_role_is_the_only_violation_project_group_grant if {
	not project_group_grant.allow with input as request("admin")
	fields := {v.field | some v in project_group_grant.violation} with input as request("admin")
	fields == {"role"}
}

test_refused_role_is_the_only_violation_project_group_revoke if {
	not project_group_revoke.allow with input as request("admin")
	fields := {v.field | some v in project_group_revoke.violation} with input as request("admin")
	fields == {"role"}
}
