# METADATA
# custom:
#   account_access: required
#   operation: write
# description: Policy for creating mapping rulesets
package identity.mapping.ruleset.create

import data.common.grant
import data.common.mapping as mapping_common
import data.common.service_delegation
import data.common.user_access_token

# Create MappingRuleSet (MappingRuleSetCreate).
#
# The `input.target.mapping` is the new ruleset object (MappingRuleSetCreate):
#   mapping_id:               string (optional)    Explicit ruleset ID.
#   domain_id:                string (optional)    Domain scope; null == global.
#   source:                   object               IdentitySource: { type, idp_id/cluster_id/trust_domain }.
#   domain_resolution_mode:   object               { type: "fixed" | "claims_or_mapping" | "claims_only", allowed_domains }.
#   enabled:                  boolean              Enabled state.
#   rules:                    array                Array of MappingRule. Each
#                                                  rule may have identity.is_system.
#
# The `input.existing` is null.
#
# Rules:
# - Only admin can create rulesets with domain_id unset (global).
# - Domain manager can create rulesets with domain_id matching their scope.
# - is_system requires admin.
# - claims_mode_resolution requires admin.
# - Authorizations granting system scope or scope in another domain require
#   admin, as do groups and users of another domain.
# - Roles other than manager, member, reader and scim_provisioner require admin.

default allow := false

allow if {
	not mapping_common.global_ruleset
	mapping_common.own_ruleset_held("manager")
	not mapping_common.is_system_ruleset
	not mapping_common.claims_mode_resolution
	not mapping_common.out_of_domain_authorization
	not mapping_common.unmanaged_role
	user_access_token.account_access
	service_delegation.write_access
}

allow if {
	grant.global("admin")
	user_access_token.account_access
	service_delegation.write_access
}

# The admin-socket SVID (`interface_admin.admin_svid`) is a roleless
# system admin identified by `is_admin`.
allow if {
	input.credentials.is_admin
	user_access_token.account_access
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": msg} if {
	mapping_common.global_ruleset
	not grant.global("admin")
	not input.credentials.is_admin
	msg := "creating a global mapping ruleset requires `admin` role."
}

violation contains {"field": "domain_id", "msg": msg} if {
	mapping_common.foreign_ruleset
	not grant.global("admin")
	not input.credentials.is_admin
	msg := "creating a mapping ruleset for another domain requires `admin` role."
}

violation contains {"field": "is_system", "msg": msg} if {
	mapping_common.is_system_ruleset
	not grant.global("admin")
	not input.credentials.is_admin
	msg := "creating a system mapping ruleset requires `admin` role."
}

violation contains {"field": "authorizations", "msg": msg} if {
	mapping_common.out_of_domain_authorization
	not grant.global("admin")
	not input.credentials.is_admin
	msg := "granting system scope or reaching into another domain requires `admin` role."
}

violation contains {"field": "domain_resolution_mode", "msg": msg} if {
	mapping_common.claims_mode_resolution
	not grant.global("admin")
	not input.credentials.is_admin
	msg := "claims-based domain resolution mode requires `admin` role."
}

violation contains {"field": "role", "msg": msg} if {
	mapping_common.own_ruleset
	not mapping_common.is_system_ruleset
	not mapping_common.claims_mode_resolution
	not grant.global("admin")
	not input.credentials.is_admin
	not grant.anywhere("manager")
	msg := "creating a mapping ruleset requires `manager` role."
}

violation contains {"field": "authorizations", "msg": msg} if {
	mapping_common.unmanaged_role
	not grant.global("admin")
	not input.credentials.is_admin
	msg := "mapping roles other than `manager`, `member`, `reader` and `scim_provisioner` requires `admin` role."
}

violation contains service_delegation.refusal if service_delegation.delegated_service
