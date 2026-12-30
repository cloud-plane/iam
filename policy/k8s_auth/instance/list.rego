# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for listing k8s auth instances
package identity.k8s_auth.instance.list

import data.common.identity_domain
import data.common.list_filters

# List k8s auth instances.
#
# The `input.target.instance` contains query parameters (K8sAuthInstanceListParameters):
#   domain_id:    string (optional)  Domain id.
#   name:         string (optional)  Name.
#
# The `input.existing` is null
#
default allow := false

filters := list_filters.own_domain("instance")

allow if {
	"admin" in input.credentials.roles
}

allow if {
	identity_domain.own_target
	"reader" in input.credentials.roles
}

# allow listing when the domain_id is unset. Code is responsible for setting
# domain_id to the current one.
allow if {
	input.target.instance.domain_id == null
	"reader" in input.credentials.roles
}

violation contains {"field": "domain_id", "msg": "listing k8s_auth instance for other domain requires `admin` role."} if {
	identity_domain.foreign_target
	not "admin" in input.credentials.roles
}

violation contains {"field": "role", "msg": "listing k8s_auth instance requires `reader` role."} if {
	identity_domain.own_target
	not "reader" in input.credentials.roles
}
