package test_invitation_create

import data.identity.invitation.create
import data.test_invitation_common as c

test_domain_manager_allowed if {
	create.allow with input as c.create_input(c.manager)
}

test_domain_admin_allowed if {
	admin := c.user({"roles": ["admin"], "domain_id": "d1"})
	create.allow with input as c.create_input(admin)
}

test_system_admin_allowed if {
	sys := c.user({"roles": ["admin"], "system": "all"})
	create.allow with input as c.create_input(sys)
}

test_member_denied if {
	not create.allow with input as c.create_input(c.user({"domain_id": "d1"}))
}

test_manager_of_another_domain_denied if {
	other := c.user({"roles": ["manager"], "domain_id": "d2"})
	not create.allow with input as c.create_input(other)
}

test_admin_of_another_scope_denied if {
	other := c.user({"roles": ["admin"], "domain_id": "d2"})
	not create.allow with input as c.create_input(other)
	project_admin := c.user({"roles": ["admin"], "project_id": "p1"})
	not create.allow with input as c.create_input(project_admin)
}

test_delegated_chain_denied if {
	trust := object.union(c.manager, {"is_delegated": true, "auth_type": "trust"})
	not create.allow with input as c.create_input(trust)
	admin_ac := c.user({"roles": ["admin"], "domain_id": "d1", "is_delegated": true, "auth_type": "application_credential"})
	not create.allow with input as c.create_input(admin_ac)
}

test_actor_and_service_grant_denied if {
	actor := object.union(c.manager, {"actor": {"client_id": "heat"}})
	not create.allow with input as c.create_input(actor)
	sg := object.union(c.manager, {"service_grant_id": "g1"})
	not create.allow with input as c.create_input(sg)
}

test_manager_without_domain_scope_denied if {
	unscoped := c.user({"roles": ["manager"]})
	not create.allow with input as c.create_input(unscoped)
}
