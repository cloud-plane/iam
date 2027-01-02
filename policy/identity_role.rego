# METADATA
# description: Role scoping predicates
package common.identity_role

import data.common.grant

# A role without a domain_id (orphaned).
# For create/update: in input.target.role.
# For show/delete: in input.existing.role.
orphaned_role if {
	input.target.role.domain_id == null
}

orphaned_role if {
	input.existing.role.domain_id == null
}

global_role if {
	orphaned_role
}

# Roles a domain manager is allowed to delegate (mirrors the Python Keystone
# `domain_managed_target_role` rule): only manager, member and reader.
# For grant/revoke the role is in input.target.role (or input.existing.role).
domain_managed_target_role if {
	input.target.role.name in {"manager", "member", "reader"}
}

domain_managed_target_role if {
	input.existing.role.name in {"manager", "member", "reader"}
}

own_role_held(role) if {
	input.target.role.domain_id != null
	grant.domain(role, input.target.role.domain_id)
}

own_role_held(role) if {
	input.existing.role.domain_id != null
	grant.domain(role, input.existing.role.domain_id)
}

# A role the caller may hand out or take back where the request sits: a
# global role, or a domain role on its own domain. The caller of this rule has
# shown that `role` is held on the domains the request is about, which is what
# a scope-less token has to show too: it holds no role on every resource.
own_role_or_global_role_delegable(_) if {
	global_role
}

own_role_or_global_role_delegable(role) if {
	own_role_held(role)
}
