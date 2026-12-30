# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for listing users
package identity.user.list

import data.common.grant
import data.common.identity_domain

# List users.
#
# The `input.target.user` contains query parameters:
#   domain_id: string (optional)  Filter users by Domain ID.
#   name:      string (optional)  Filter users by Name.
#   unique_id: string (optional)  Filter users by the federated unique ID.
#
# The `input.existing` is null
#
default allow := false

allow if {
	input.credentials.is_admin
}

# The token roles of a scoped token, or the system roles without a scope.
allow if grant.anywhere("admin")

allow if grant.system("reader")

# `domain_id` is the filter the listing runs with: given by the caller, or
# taken from `OpenStack-Target`.
allow if grant.domain("reader", input.target.user.domain_id)

#allow if {
#  response := http.send({
#    "method": "HEAD",
#    "url": sprintf("https://localhost:8215/v3/projects/%s/users/%s/roles/reader", [input.credentials.project_id, input.credentials.user_id]),
#    "tls_client_cert_file": "/tmp/certs/svid.0.pem",
#    "tls_client_key_file": "/tmp/certs/svid.0.key",
#    "tls_ca_cert_file": "/tmp/certs/bundle.0.pem",
#    "tls_insecure_skip_verify": true
#  })
#  response.status_code == 200
#}

violation contains {"field": "domain_id", "msg": "listing users in domain different to the domain scope requires `admin` role."} if {
	not grant.anywhere("admin")
	grant.anywhere("manager")
	not identity_domain.domain_matches_domain_scope
}

violation contains {"field": "domain_id", "msg": "listing users requires a reader role with the domain scope."} if {
	not grant.anywhere("admin")
	not grant.domain("reader", input.target.user.domain_id)
	identity_domain.domain_matches_domain_scope
}
