package test_invitation

import data.identity.invitation.create
import data.identity.invitation.delete
import data.identity.invitation.list
import data.identity.invitation.show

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

create_input(creds) := {"credentials": creds, "target": {"invitation": {"domain_id": "d1", "invitee_type": "email", "grants": []}}, "existing": {"invitation": null}}

list_input(creds) := {"credentials": creds, "target": {"invitation": {"domain_id": "d1", "state": null}}, "existing": {"invitation": null}}

existing_input(creds) := {"credentials": creds, "target": {"invitation": null}, "existing": {"invitation": inv}}

test_domain_manager_allowed_everywhere if {
	create.allow with input as create_input(manager)
	list.allow with input as list_input(manager)
	show.allow with input as existing_input(manager)
	delete.allow with input as existing_input(manager)
}

test_admin_allowed if {
	admin := user({"roles": ["admin"], "domain_id": "d1"})
	create.allow with input as create_input(admin)
	show.allow with input as existing_input(admin)
}

test_member_denied if {
	not create.allow with input as create_input(user({"domain_id": "d1"}))
	not list.allow with input as list_input(user({"domain_id": "d1"}))
	not show.allow with input as existing_input(user({"domain_id": "d1"}))
	not delete.allow with input as existing_input(user({"domain_id": "d1"}))
}

test_manager_of_another_domain_denied if {
	other := user({"roles": ["manager"], "domain_id": "d2"})
	not create.allow with input as create_input(other)
	not list.allow with input as list_input(other)
	not show.allow with input as existing_input(other)
	not delete.allow with input as existing_input(other)
}

test_manager_without_domain_scope_denied if {
	unscoped := user({"roles": ["manager"]})
	not create.allow with input as create_input(unscoped)
}

test_delegated_chains_denied if {
	trust := object.union(manager, {"is_delegated": true, "auth_type": "trust"})
	not create.allow with input as create_input(trust)
	not delete.allow with input as existing_input(trust)
	admin_ac := user({"roles": ["admin"], "is_delegated": true, "auth_type": "application_credential"})
	not create.allow with input as create_input(admin_ac)
}

test_actor_and_service_grant_denied if {
	actor := object.union(manager, {"actor": {"client_id": "heat"}})
	not show.allow with input as existing_input(actor)
	sg := object.union(manager, {"service_grant_id": "g1"})
	not show.allow with input as existing_input(sg)
}

test_missing_invitation_is_decided_by_domain if {
	missing := {"credentials": manager, "target": {"invitation": null}, "existing": {"invitation": {"id": "nope", "domain_id": "d1"}}}
	show.allow with input as missing
	other := {"credentials": manager, "target": {"invitation": null}, "existing": {"invitation": {"id": "nope", "domain_id": "d9"}}}
	not show.allow with input as other
}

test_admin_of_another_scope_denied if {
	other := user({"roles": ["admin"], "domain_id": "d2"})
	not show.allow with input as existing_input(other)
	not delete.allow with input as existing_input(other)
	not list.allow with input as list_input(other)
	project_admin := user({"roles": ["admin"], "project_id": "p1"})
	not delete.allow with input as existing_input(project_admin)
}

test_system_admin_allowed if {
	sys := user({"roles": ["admin"], "system": "all"})
	show.allow with input as existing_input(sys)
	delete.allow with input as existing_input(sys)
}
