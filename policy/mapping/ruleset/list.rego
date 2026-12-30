# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for listing mapping rulesets
package identity.mapping.ruleset.list

import data.common.list_filters
import data.common.mapping as mapping_common

# List MappingRuleSets.
#
# The `input.target.mapping` is the query parameters (MappingRuleSetListParameters):
#   domain_id:    string (optional)   Filter by domain.
#   enabled:      boolean (optional)   Filter by enabled state.
#   limit:        number (optional)    Pagination limit.
#   marker:       string (optional)    Pagination marker.
#
# The `input.existing` is null.
#
# `filters` tells the handler what the listing is limited to: the domain of the
# caller unless it may look at other domains (`common.list_filters`).
default allow := false

filters := list_filters.own_domain("mapping")

allow if {
	"admin" in input.credentials.roles
}

allow if {
	input.credentials.is_admin
}

allow if {
	mapping_common.own_ruleset
	"reader" in input.credentials.roles
}

allow if {
	mapping_common.global_ruleset
	"reader" in input.credentials.roles
}

violation contains {"field": "domain_id", "msg": msg} if {
	mapping_common.foreign_ruleset
	not "admin" in input.credentials.roles
	not input.credentials.is_admin
	msg := "listing mapping rulesets for other domain requires `admin` role."
}

violation contains {"field": "role", "msg": msg} if {
	mapping_common.own_ruleset
	not "admin" in input.credentials.roles
	not "reader" in input.credentials.roles
	msg := "listing own mapping rulesets requires `reader` role."
}

violation contains {"field": "role", "msg": msg} if {
	mapping_common.global_ruleset
	not "admin" in input.credentials.roles
	not "reader" in input.credentials.roles
	msg := "listing global mapping rulesets requires `reader` role."
}
