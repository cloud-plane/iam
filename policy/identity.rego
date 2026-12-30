# METADATA
# description: Core identity predicates and helper rules for Keystone4 policies
package common.identity

import data.common.grant

is_system_admin if {
	grant.system("admin")
}
