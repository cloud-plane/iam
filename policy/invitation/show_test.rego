package test_invitation_show

import data.identity.invitation.show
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
	show.allow with input as test_facts.bound(existing_input(manager))
}

test_domain_admin_allowed if {
	admin := user({"roles": ["admin"], "domain_id": "d1"})
	show.allow with input as test_facts.bound(existing_input(admin))
}

test_system_admin_allowed if {
	sys := user({"roles": ["admin"], "system": "all"})
	show.allow with input as test_facts.bound(existing_input(sys))
}

test_member_denied if {
	not show.allow with input as test_facts.bound(existing_input(user({"domain_id": "d1"})))
}

test_manager_of_another_domain_denied if {
	other := user({"roles": ["manager"], "domain_id": "d2"})
	not show.allow with input as test_facts.bound(existing_input(other))
}

test_admin_of_another_scope_denied if {
	other := user({"roles": ["admin"], "domain_id": "d2"})
	not show.allow with input as test_facts.bound(existing_input(other))
	project_admin := user({"roles": ["admin"], "project_id": "p1"})
	not show.allow with input as test_facts.bound(existing_input(project_admin))
}

test_delegated_chain_denied if {
	trust := object.union(manager, {"is_delegated": true, "auth_type": "trust"})
	not show.allow with input as test_facts.bound(existing_input(trust))
	admin_ac := user({"roles": ["admin"], "domain_id": "d1", "is_delegated": true, "auth_type": "application_credential"})
	not show.allow with input as test_facts.bound(existing_input(admin_ac))
}

test_actor_and_service_grant_denied if {
	actor := object.union(manager, {"actor": {"client_id": "heat"}})
	not show.allow with input as test_facts.bound(existing_input(actor))
	sg := object.union(manager, {"service_grant_id": "g1"})
	not show.allow with input as test_facts.bound(existing_input(sg))
}

test_missing_invitation_is_decided_by_domain if {
	missing := {"credentials": manager, "target": {"invitation": null}, "existing": {"invitation": {"id": "nope", "domain_id": "d1"}}}
	show.allow with input as test_facts.bound(missing)
	other := {"credentials": manager, "target": {"invitation": null}, "existing": {"invitation": {"id": "nope", "domain_id": "d9"}}}
	not show.allow with input as test_facts.bound(other)
}
