package test_invitation_own

import data.identity.invitation.accept
import data.identity.invitation.decline
import data.identity.invitation.list_own
import data.identity.invitation.show_own

user(extra) := object.union(
	{
		"user_id": "u2",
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

plain(creds) := {"credentials": creds, "target": {"invitation": null}, "existing": {"invitation": null}}

item(invitee) := {"id": "i1", "domain_id": "d1", "invitee": invitee}

with_item(creds, invitee) := {"credentials": creds, "target": {"invitation": null}, "existing": {"invitation": item(invitee)}}

test_any_direct_user_may_try if {
	accept.allow with input as plain(user({}))
	decline.allow with input as plain(user({}))
	list_own.allow with input as plain(user({}))
}

test_delegated_chains_denied if {
	trust := user({"is_delegated": true, "auth_type": "trust"})
	not accept.allow with input as plain(trust)
	not decline.allow with input as plain(trust)
	not list_own.allow with input as plain(trust)
	sg := user({"service_grant_id": "g1"})
	not accept.allow with input as plain(sg)
	actor := user({"actor": {"client_id": "heat"}})
	not list_own.allow with input as plain(actor)
}

test_show_own_only_for_the_named_user if {
	named := {"type": "user", "user": {"issuer": "local", "user_id": "u2"}}
	show_own.allow with input as with_item(user({}), named)
	other := {"type": "user", "user": {"issuer": "local", "user_id": "u3"}}
	not show_own.allow with input as with_item(user({}), other)
}

test_show_own_never_for_link_only_or_email if {
	not show_own.allow with input as with_item(user({}), {"type": "link_only"})
	not show_own.allow with input as with_item(user({}), {"type": "email"})
}

test_show_own_denied_for_delegated if {
	named := {"type": "user", "user": {"issuer": "local", "user_id": "u2"}}
	trust := user({"is_delegated": true, "auth_type": "trust"})
	not show_own.allow with input as with_item(trust, named)
}
