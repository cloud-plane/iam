# METADATA
# custom:
#   account_access: required
#   operation: write
# description: Policy for updating mapping rulesets and mutating rules
package identity.mapping.ruleset.update

import data.common.grant
import data.common.mapping as mapping_common
import data.common.service_delegation
import data.common.user_access_token

# Update MappingRuleSet (PUT) via MappingRuleSetUpdate, or mutate rules
# (POST /v4/mappings/{mapping_id}/rules/mutate) via RuleMutations.
# Shared policy: identity/mapping/ruleset/update
#
# The `input.target.mapping` is the update payload (MappingRuleSetUpdate) or
# rule mutations (RuleMutations):
#   enabled:                  boolean (optional)   Enable/disable the ruleset.
#   domain_resolution_mode:   object (optional)    Domain resolution configuration.
#   rules:                    array (optional)     Updated mapping rules.
#
# The `input.existing.mapping` is the stored MappingRuleSet object:
#   mapping_id:               string               The ruleset ID.
#   domain_id:                string | null        Domain (null means global).
#   enabled:                  boolean              Current enabled state.
#   rules:                    array                Current mapping rules.
#                                                Each rule may have identity.is_system.

default allow := false

allow if {
	grant.global("admin")
	user_access_token.account_access
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	user_access_token.account_access
	service_delegation.write_access
}

allow if {
	mapping_common.own_ruleset_held("manager")
	not mapping_common.is_system_ruleset
	not mapping_common.out_of_domain_authorization
	not mapping_common.unmanaged_role
	user_access_token.account_access
	service_delegation.write_access
}

violation contains {"field": "is_system", "msg": msg} if {
	mapping_common.is_system_ruleset
	not grant.global("admin")
	not input.credentials.is_admin
	msg := "updating system mapping ruleset requires `admin` role."
}

violation contains {"field": "authorizations", "msg": msg} if {
	mapping_common.out_of_domain_authorization
	not grant.global("admin")
	not input.credentials.is_admin
	msg := "granting system scope or reaching into another domain requires `admin` role."
}

violation contains {"field": "domain_id", "msg": msg} if {
	mapping_common.foreign_ruleset
	not grant.global("admin")
	not input.credentials.is_admin
	msg := "updating mapping ruleset for other domain requires `admin` role."
}

violation contains {"field": "domain_id", "msg": msg} if {
	mapping_common.global_ruleset
	not grant.global("admin")
	not input.credentials.is_admin
	msg := "updating global mapping ruleset requires `admin` role."
}

violation contains {"field": "role", "msg": msg} if {
	mapping_common.own_ruleset
	not grant.global("admin")
	not grant.anywhere("manager")
	msg := "updating mapping ruleset requires `manager` role."
}

violation contains {"field": "authorizations", "msg": msg} if {
	mapping_common.unmanaged_role
	not grant.global("admin")
	not input.credentials.is_admin
	msg := "mapping roles other than `manager`, `member`, `reader` and `scim_provisioner` requires `admin` role."
}

violation contains service_delegation.refusal if service_delegation.delegated_service
