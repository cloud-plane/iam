# METADATA
# custom:
#   account_access: required
#   operation: write
# description: Policy for updating k8s auth instances
package identity.k8s_auth.instance.update

import data.common.grant
import data.common.identity_domain
import data.common.service_delegation
import data.common.user_access_token

# Update k8s auth instance.
#
# The `input.target.instance` is the update patch (K8sAuthInstanceUpdate):
#   ca_cert:             string (optional)  PEM encoded CA cert.
#   disable_local_ca_jwt: bool (optional)   Disable defaulting to local CA cert and JWT.
#   enabled:             bool (optional)    If the instance is enabled.
#   host:                string (optional)  Host of the Kubernetes API server.
#   name:                string (optional)  K8s auth name.
#
# The `input.existing.instance` is the stored instance object (K8sAuthInstance):
#   ca_cert:             string (optional)  PEM encoded CA cert.
#   disable_local_ca_jwt: bool              Disable defaulting to local CA cert and JWT.
#   domain_id:           string            Domain ID owning the K8s auth configuration.
#   enabled:             bool              If the instance is enabled.
#   host:                string            Host of the Kubernetes API server.
#   id:                  string            K8s auth configuration ID.
#   name:                string (optional)  K8s auth name.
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

violation contains {"field": "domain_id", "msg": "updating k8s_auth instance for other domain requires `admin` role."} if {
	identity_domain.foreign_target
	not grant.anywhere("admin")
}

violation contains {"field": "role", "msg": "updating k8s_auth instance requires `manager` role."} if {
	identity_domain.own_target
	not grant.anywhere("member")
}

violation contains service_delegation.refusal if service_delegation.delegated_service
