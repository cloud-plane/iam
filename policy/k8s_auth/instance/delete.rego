# METADATA
# custom:
#   account_access: open
#   operation: write
# description: Policy for deleting k8s auth instances
package identity.k8s_auth.instance.delete

import data.common.grant
import data.common.identity_domain
import data.common.service_delegation

# Delete k8s auth instance.
#
# The `input.target.instance` is the stored instance object (K8sAuthInstance):
#   domain_id:    string        domain ID
#   id:           string        instance ID
#
# The `input.existing` is null
#
default allow := false

allow if {
	grant.anywhere("admin")
	service_delegation.write_access
}

allow if {
	identity_domain.own_target
	grant.anywhere("manager")
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": "deleting k8s_auth instance for other domain requires `admin` role."} if {
	identity_domain.foreign_target
	not grant.anywhere("admin")
}

violation contains {"field": "role", "msg": "deleting k8s_auth instance requires `manager` role."} if {
	identity_domain.own_target
	not grant.anywhere("member")
}

violation contains service_delegation.refusal if service_delegation.delegated_service
