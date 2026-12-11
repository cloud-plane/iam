package test_invitation_delete

import data.identity.invitation.delete
import data.test_invitation_common as c

test_domain_manager_allowed if {
	delete.allow with input as c.existing_input(c.manager)
}

test_domain_admin_allowed if {
	admin := c.user({"roles": ["admin"], "domain_id": "d1"})
	delete.allow with input as c.existing_input(admin)
}

test_system_admin_allowed if {
	sys := c.user({"roles": ["admin"], "system": "all"})
	delete.allow with input as c.existing_input(sys)
}

test_member_denied if {
	not delete.allow with input as c.existing_input(c.user({"domain_id": "d1"}))
}

test_manager_of_another_domain_denied if {
	other := c.user({"roles": ["manager"], "domain_id": "d2"})
	not delete.allow with input as c.existing_input(other)
}

test_admin_of_another_scope_denied if {
	other := c.user({"roles": ["admin"], "domain_id": "d2"})
	not delete.allow with input as c.existing_input(other)
	project_admin := c.user({"roles": ["admin"], "project_id": "p1"})
	not delete.allow with input as c.existing_input(project_admin)
}

test_delegated_chain_denied if {
	trust := object.union(c.manager, {"is_delegated": true, "auth_type": "trust"})
	not delete.allow with input as c.existing_input(trust)
	admin_ac := c.user({"roles": ["admin"], "domain_id": "d1", "is_delegated": true, "auth_type": "application_credential"})
	not delete.allow with input as c.existing_input(admin_ac)
}

test_actor_and_service_grant_denied if {
	actor := object.union(c.manager, {"actor": {"client_id": "heat"}})
	not delete.allow with input as c.existing_input(actor)
	sg := object.union(c.manager, {"service_grant_id": "g1"})
	not delete.allow with input as c.existing_input(sg)
}
