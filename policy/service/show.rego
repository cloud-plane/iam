# METADATA
# custom:
#   account_access: open
#   operation: read
# title: Show service
# description: Policy for fetching a single catalog service
package identity.service.show

import data.common.operation

# Show service.
#
# The `input.existing.service` is the stored service object (Service):
#   id:       string            Service ID.
#   type:     string (optional) The service type.
#   enabled:  bool              Whether the service appears in the catalog.
#   name:     string (optional) The service name.
#
# The `input.target` is null
#
default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	operation.holds_action("identity:service:show", {})
}

allow if {
	input.credentials.is_admin
}
