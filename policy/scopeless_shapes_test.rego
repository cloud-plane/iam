# Decisions without a token scope, from facts only.
package test_scopeless_shapes

import data.identity.credential.list as credential_list
import data.identity.credential.show as credential_show
import data.identity.federation.identity_provider.show as idp_show
import data.identity.k8s_auth.instance.show as k8s_show
import data.identity.project.user.role.grant as role_grant
import data.identity.role.imply_rule.create as imply_create
import data.identity.token.token_restriction.create as restriction_create
import data.test_facts

caller := {"user_id": "u1", "user_domain_id": "d1", "auth_type": "password", "is_delegated": false}

held(part) := object.union(
	{"systems": {}, "domains": {}, "projects": {}, "anywhere": [], "global": []},
	part,
)

system(roles) := held({"systems": {"all": roles}, "anywhere": roles, "global": roles})

grant_target(project_domain, role_domain, name) := {
	"user": {"domain_id": "other"},
	"project": {"id": "p1", "domain_id": project_domain},
	"role": {"domain_id": role_domain, "name": name},
}

manager_d1 := held({"domains": {"d1": ["manager"]}})

test_grant_by_manager_of_the_project_domain if {
	role_grant.allow with input as test_facts.bound({"credentials": caller, "facts": manager_d1, "target": grant_target("d1", null, "member")})
	role_grant.allow with input as test_facts.bound({"credentials": caller, "facts": manager_d1, "target": grant_target("d1", "d1", "member")})
}

test_grant_refused_outside_the_managed_domain if {
	not role_grant.allow with input as test_facts.bound({"credentials": caller, "facts": manager_d1, "target": grant_target("d2", null, "member")})
	not role_grant.allow with input as test_facts.bound({"credentials": caller, "facts": manager_d1, "target": grant_target("d1", "d2", "member")})
	not role_grant.allow with input as test_facts.bound({"credentials": caller, "facts": manager_d1, "target": grant_target("d1", null, "admin")})
}

test_grant_refused_to_a_project_or_system_manager if {
	not role_grant.allow with input as test_facts.bound({"credentials": caller, "facts": held({"projects": {"p1": ["manager"]}}), "target": grant_target("d1", null, "member")})
	not role_grant.allow with input as test_facts.bound({"credentials": caller, "facts": system(["manager"]), "target": grant_target("d1", null, "member")})
}

test_grant_by_system_admin if {
	role_grant.allow with input as test_facts.bound({"credentials": caller, "facts": system(["admin"]), "target": grant_target("d2", null, "admin")})
}

restriction(domain, user) := {"restriction": {"domain_id": domain, "user_id": user}}

test_restriction_by_domain_manager if {
	restriction_create.allow with input as test_facts.bound({"credentials": caller, "facts": manager_d1, "target": restriction("d1", "u2")})
	not restriction_create.allow with input as test_facts.bound({"credentials": caller, "facts": manager_d1, "target": restriction("d2", "u2")})
}

# The member rule names no place: without a scope only a system role counts.
test_restriction_own_needs_member_anywhere if {
	restriction_create.allow with input as test_facts.bound({"credentials": caller, "facts": system(["member"]), "target": restriction("d1", "u1")})
	not restriction_create.allow with input as test_facts.bound({"credentials": caller, "facts": held({"projects": {"p1": ["member"]}}), "target": restriction("d1", "u1")})
}

stored := {"credential": {"user_id": "u2", "project_id": "p1"}}

test_credential_read_by_system_reader if {
	credential_show.allow with input as test_facts.bound({"credentials": caller, "facts": system(["reader"]), "existing": stored})
	credential_list.allow with input as test_facts.bound({"credentials": caller, "facts": system(["reader"]), "target": {"credential": {}}})
}

test_credential_read_refused_to_a_domain_reader if {
	facts := held({"domains": {"d1": ["reader"]}, "projects": {"p1": ["reader"]}})
	not credential_show.allow with input as test_facts.bound({"credentials": caller, "facts": facts, "existing": stored})
	not credential_list.allow with input as test_facts.bound({"credentials": caller, "facts": facts, "target": {"credential": {}}})
}

test_imply_rule_by_system_admin_only if {
	imply_create.allow with input as test_facts.bound({"credentials": caller, "facts": system(["admin"])})
	not imply_create.allow with input as test_facts.bound({"credentials": caller, "facts": held({"domains": {"d1": ["admin"]}})})
}

# A role held on the domain of the resource counts without a scope; a role on
# another domain, or a project, does not.
test_domain_role_counts_without_a_scope if {
	idp_show.allow with input as test_facts.bound({"credentials": caller, "facts": held({"domains": {"d1": ["reader"]}}), "target": {"identity_provider": {"domain_id": "d1"}}})
	not idp_show.allow with input as test_facts.bound({"credentials": caller, "facts": held({"domains": {"d2": ["reader"]}}), "target": {"identity_provider": {"domain_id": "d1"}}})
	not idp_show.allow with input as test_facts.bound({"credentials": caller, "facts": held({"projects": {"p1": ["reader"]}}), "target": {"identity_provider": {"domain_id": "d1"}}})
}

test_k8s_instance_show_by_domain_reader_without_a_scope if {
	k8s_show.allow with input as test_facts.bound({"credentials": caller, "facts": held({"domains": {"d1": ["reader"]}}), "existing": {"instance": {"domain_id": "d1"}}})
	not k8s_show.allow with input as test_facts.bound({"credentials": caller, "facts": held({"domains": {"d2": ["reader"]}}), "existing": {"instance": {"domain_id": "d1"}}})
}
