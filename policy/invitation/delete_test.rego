package test_invitation_delete

import data.identity.invitation.delete
import data.test_facts

inv := {"id": "i1", "domain_id": "d1"}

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

existing_input(creds) := {"credentials": creds, "target": {"invitation": null}, "existing": {"invitation": inv}}

test_domain_manager_allowed if {
	delete.allow with input as test_facts.bound(existing_input(manager))
}

test_domain_admin_allowed if {
	admin := user({"roles": ["admin"], "domain_id": "d1"})
	delete.allow with input as test_facts.bound(existing_input(admin))
}

test_system_admin_allowed if {
	sys := user({"roles": ["admin"], "system": "all"})
	delete.allow with input as test_facts.bound(existing_input(sys))
}

test_member_denied if {
	not delete.allow with input as test_facts.bound(existing_input(user({"domain_id": "d1"})))
}

test_manager_of_another_domain_denied if {
	other := user({"roles": ["manager"], "domain_id": "d2"})
	not delete.allow with input as test_facts.bound(existing_input(other))
}

test_admin_of_another_scope_denied if {
	other := user({"roles": ["admin"], "domain_id": "d2"})
	not delete.allow with input as test_facts.bound(existing_input(other))
	project_admin := user({"roles": ["admin"], "project_id": "p1"})
	not delete.allow with input as test_facts.bound(existing_input(project_admin))
}

test_delegated_chain_denied if {
	trust := object.union(manager, {"is_delegated": true, "auth_type": "trust"})
	not delete.allow with input as test_facts.bound(existing_input(trust))
	admin_ac := user({"roles": ["admin"], "domain_id": "d1", "is_delegated": true, "auth_type": "application_credential"})
	not delete.allow with input as test_facts.bound(existing_input(admin_ac))
}

test_actor_and_service_grant_denied if {
	actor := object.union(manager, {"actor": {"client_id": "heat"}})
	not delete.allow with input as test_facts.bound(existing_input(actor))
	sg := object.union(manager, {"service_grant_id": "g1"})
	not delete.allow with input as test_facts.bound(existing_input(sg))
}
