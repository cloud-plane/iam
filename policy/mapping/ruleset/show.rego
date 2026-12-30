# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for viewing mapping ruleset details
package identity.mapping.ruleset.show

import data.common.grant
import data.common.mapping as mapping_common

# Show MappingRuleSet.
#
# The `input.target` is null.
#
# The `input.existing.mapping` is the stored MappingRuleSet object:
#   mapping_id:               string               The ruleset ID.
#   domain_id:                string | null        Domain (null means global).
#   enabled:                  boolean              Enabled state.
#   rules:                    array                Mapping rules. Each rule may
#                                                  have identity.is_system.

default allow := false

allow if {
	grant.anywhere("admin")
}

allow if {
	input.credentials.is_admin
}

allow if {
	mapping_common.own_ruleset
	grant.anywhere("reader")
}

allow if {
	mapping_common.global_ruleset
	grant.anywhere("reader")
}

violation contains {"field": "domain_id", "msg": msg} if {
	mapping_common.foreign_ruleset
	not grant.anywhere("admin")
	not input.credentials.is_admin
	msg := "showing mapping ruleset for other domain requires `admin` role."
}

violation contains {"field": "role", "msg": msg} if {
	mapping_common.own_ruleset
	not grant.anywhere("admin")
	not grant.anywhere("reader")
	msg := "showing own mapping ruleset requires `reader` role."
}

violation contains {"field": "role", "msg": msg} if {
	mapping_common.global_ruleset
	not grant.anywhere("admin")
	not grant.anywhere("reader")
	msg := "showing global mapping ruleset requires `reader` role."
}
