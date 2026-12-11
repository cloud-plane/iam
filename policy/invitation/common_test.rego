package test_invitation_common

# Shared input builders for the per-endpoint invitation policy tests.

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
