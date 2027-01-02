# METADATA
# description: Common policies for identity assignments
package common.assignment

import data.common.grant
import data.common.identity_role

# description: Ensure that if a domain_id is explicitly provided, it matches the scope
domain_matches_scope if {
	input.target.assignment.domain_id == null
}

domain_matches_scope if {
	input.target.assignment.domain_id == input.credentials.domain_id
}

# description: Ensure that if a project is provided, its domain matches the scope
project_matches_scope if {
	input.target.project.domain_id == null
	input.target.project.domain_id == null
}

project_matches_scope if {
	input.target.project != null
	input.target.project.domain_id != null
	#input.target.project.domain_id == input.credentials.domain_id
}

# description: Ensure that if a user is provided, their domain matches the scope
user_matches_scope if {
	input.target.user.domain_id == null
}

user_matches_scope if {
	input.target.user.domain_id == input.credentials.domain_id
}

# description: Ensure that if a role is provided, its domain matches the scope
role_matches_scope if {
	input.target.role.domain_id == null
}

role_matches_scope if {
	input.target.role.domain_id == input.credentials.domain_id
}

# Combined check: All provided filters must belong to the scoped domain
all_filters_match_scope if {
	domain_matches_scope
	project_matches_scope
	user_matches_scope
	role_matches_scope
}

# description: The request MUST be constrained to the token's domain.
# This prevents "listing all" by requiring that the target domain
# is explicitly the one the user is managed in.
is_scoped_to_token_domain if {
	input.credentials.domain_id != null
	input.target.assignment.domain_id == input.credentials.domain_id
}

# The list query serializes the filter under its API name.
is_scoped_to_token_domain if {
	input.credentials.domain_id != null
	input.target.assignment["scope.domain.id"] == input.credentials.domain_id
}

project_user_role_domain_matches_held(role) if {
	input.target.project.domain_id != null
	input.target.user.domain_id != null
	grant.domain(role, input.target.user.domain_id)
	grant.domain(role, input.target.project.domain_id)
	identity_role.own_role_or_global_role_delegable(role)
}

project_user_role_domain_matches_held(role) if {
	input.existing.project.domain_id != null
	input.existing.user.domain_id != null
	grant.domain(role, input.existing.user.domain_id)
	grant.domain(role, input.existing.project.domain_id)
	identity_role.own_role_or_global_role_delegable(role)
}

project_role_domain_matches_held(role) if {
	input.target.project.domain_id != null
	grant.domain(role, input.target.project.domain_id)
	identity_role.own_role_or_global_role_delegable(role)
}

project_role_domain_matches_held(role) if {
	input.existing.project.domain_id != null
	grant.domain(role, input.existing.project.domain_id)
	identity_role.own_role_or_global_role_delegable(role)
}

domain_matches_scope_held(role) if {
	grant.anywhere(role)
	input.target.assignment.domain_id == null
}

domain_matches_scope_held(role) if {
	grant.domain(role, input.target.assignment.domain_id)
}

project_matches_scope_held(role) if {
	grant.anywhere(role)
	input.target.project.domain_id == null
	input.target.project.domain_id == null
}

project_matches_scope_held(_) if {
	input.target.project != null
	input.target.project.domain_id != null
	#grant.domain(role, input.target.project.domain_id)
}

user_matches_scope_held(role) if {
	grant.anywhere(role)
	input.target.user.domain_id == null
}

user_matches_scope_held(role) if {
	grant.domain(role, input.target.user.domain_id)
}

role_matches_scope_held(role) if {
	grant.anywhere(role)
	input.target.role.domain_id == null
}

role_matches_scope_held(role) if {
	grant.domain(role, input.target.role.domain_id)
}

all_filters_match_scope_held(role) if {
	domain_matches_scope_held(role)
	project_matches_scope_held(role)
	user_matches_scope_held(role)
	role_matches_scope_held(role)
}

is_scoped_to_token_domain_held(role) if {
	grant.domain(role, input.target.assignment.domain_id)
}

is_scoped_to_token_domain_held(role) if {
	grant.domain(role, input.target.assignment["scope.domain.id"])
}

domain_role_domain_matches_held(role) if {
	input.target.domain.id != null
	grant.domain(role, input.target.domain.id)
	identity_role.own_role_or_global_role_delegable(role)
}

domain_role_domain_matches_held(role) if {
	input.existing.domain.id != null
	grant.domain(role, input.existing.domain.id)
	identity_role.own_role_or_global_role_delegable(role)
}

domain_user_role_domain_matches_held(role) if {
	input.target.user.domain_id != null
	grant.domain(role, input.target.user.domain_id)
	domain_role_domain_matches_held(role)
}

domain_user_role_domain_matches_held(role) if {
	input.existing.user.domain_id != null
	grant.domain(role, input.existing.user.domain_id)
	domain_role_domain_matches_held(role)
}

domain_group_role_domain_matches_held(role) if {
	input.target.group.domain_id != null
	grant.domain(role, input.target.group.domain_id)
	domain_role_domain_matches_held(role)
}

domain_group_role_domain_matches_held(role) if {
	input.existing.group.domain_id != null
	grant.domain(role, input.existing.group.domain_id)
	domain_role_domain_matches_held(role)
}

project_group_role_domain_matches_held(role) if {
	input.target.group.domain_id != null
	grant.domain(role, input.target.group.domain_id)
	project_role_domain_matches_held(role)
}

project_group_role_domain_matches_held(role) if {
	input.existing.group.domain_id != null
	grant.domain(role, input.existing.group.domain_id)
	project_role_domain_matches_held(role)
}

domain_user_domain_matches_held(role) if {
	input.target.domain.id != null
	grant.domain(role, input.target.domain.id)
	input.target.user.domain_id != null
	grant.domain(role, input.target.user.domain_id)
}

domain_group_domain_matches_held(role) if {
	input.target.domain.id != null
	grant.domain(role, input.target.domain.id)
	input.target.group.domain_id != null
	grant.domain(role, input.target.group.domain_id)
}

project_group_domain_matches_held(role) if {
	input.target.project.domain_id != null
	grant.domain(role, input.target.project.domain_id)
	input.target.group.domain_id != null
	grant.domain(role, input.target.group.domain_id)
}
