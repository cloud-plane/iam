package test_invitation_create

import data.identity.invitation.create
import data.test_facts

user(extra) := object.union(
	{
		"user_id": "u9",
		"roles": ["member"],
		"is_delegated": false,
		"auth_type": "password",
		"project_id": null,
		"domain_id": null,
		"actor": null,
		"service_grant_id": null,
	},
	extra,
)

manager := user({"roles": ["manager"], "domain_id": "d1"})

create_input(creds) := {"credentials": creds, "target": {"invitation": {"domain_id": "d1", "invitee_type": "email", "grants": []}}, "existing": {"invitation": null}}

test_domain_manager_allowed if {
	create.allow with input as test_facts.bound(create_input(manager))
}

test_domain_admin_allowed if {
	admin := user({"roles": ["admin"], "domain_id": "d1"})
	create.allow with input as test_facts.bound(create_input(admin))
}

test_system_admin_allowed if {
	sys := user({"roles": ["admin"], "system": "all"})
	create.allow with input as test_facts.bound(create_input(sys))
}

test_member_denied if {
	not create.allow with input as test_facts.bound(create_input(user({"domain_id": "d1"})))
}

test_manager_of_another_domain_denied if {
	other := user({"roles": ["manager"], "domain_id": "d2"})
	not create.allow with input as test_facts.bound(create_input(other))
}

test_admin_of_another_scope_denied if {
	other := user({"roles": ["admin"], "domain_id": "d2"})
	not create.allow with input as test_facts.bound(create_input(other))
	project_admin := user({"roles": ["admin"], "project_id": "p1"})
	not create.allow with input as test_facts.bound(create_input(project_admin))
}

test_delegated_chain_denied if {
	trust := object.union(manager, {"is_delegated": true, "auth_type": "trust"})
	not create.allow with input as test_facts.bound(create_input(trust))
	admin_ac := user({"roles": ["admin"], "domain_id": "d1", "is_delegated": true, "auth_type": "application_credential"})
	not create.allow with input as test_facts.bound(create_input(admin_ac))
}

test_actor_and_service_grant_denied if {
	actor := object.union(manager, {"actor": {"client_id": "heat"}})
	not create.allow with input as test_facts.bound(create_input(actor))
	sg := object.union(manager, {"service_grant_id": "g1"})
	not create.allow with input as test_facts.bound(create_input(sg))
}

test_manager_without_domain_scope_denied if {
	unscoped := user({"roles": ["manager"]})
	not create.allow with input as test_facts.bound(create_input(unscoped))
}
