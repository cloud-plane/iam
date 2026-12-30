# METADATA
# custom:
#   account_access: required
#   operation: write
# description: Policy for creating k8s auth instances
package identity.k8s_auth.instance.create

import data.common.grant
import data.common.identity_domain
import data.common.service_delegation
import data.common.user_access_token

# Create k8s auth instance.
#
# The `input.target.instance` is the new instance object (K8sAuthInstanceCreate):
#   ca_cert:             string (optional)  PEM encoded CA cert.
#   disable_local_ca_jwt: bool (optional)   Disable defaulting to local CA cert and JWT.
#   domain_id:           string            Domain ID owning the K8s auth instance.
#   enabled:             bool              If the instance is enabled.
#   host:                string            Host of the Kubernetes API server.
#   name:                string (optional)  K8s auth name.
#
# The `input.existing` is null
#
default allow := false

allow if {
	grant.anywhere("admin")
	user_access_token.account_access
	service_delegation.write_access
}

allow if {
	identity_domain.own_target
	grant.anywhere("manager")
	user_access_token.account_access
	service_delegation.write_access
}

violation contains {"field": "domain_id", "msg": "creating k8s_auth instance for other domain requires `admin` role."} if {
	identity_domain.foreign_target
	not grant.anywhere("admin")
}

violation contains {"field": "role", "msg": "creating k8s_auth instance requires `manager` role."} if {
	identity_domain.own_target
	not grant.anywhere("member")
}

violation contains service_delegation.refusal if service_delegation.delegated_service
