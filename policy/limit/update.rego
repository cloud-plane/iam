# METADATA
# custom:
#   account_access: open
#   operation: write
# title: Update limit
# description: Policy for updating a limit
package identity.limit.update

import data.common.grant
import data.common.service_delegation

# Update limit.
#
# The `input.target.limit` is the patch (LimitUpdate):
#   resource_limit:   integer (optional) New limit value.
#   description:      string (optional)  New description.
#
# The `input.existing.limit` is the stored object (Limit):
#   id:                  string             Limit ID.
#   service_id:          string             The ID of the service.
#   region_id:           string (optional)  The ID of the region.
#   resource_name:       string             The name of the resource.
#   resource_limit:      integer            The limit value.
#   project_id:          string (optional)  The project the limit is set for.
#   domain_id:           string (optional)  The domain the limit is set for.
#   description:         string (optional)  The description.
#   project_domain_id:   string (optional)  The domain of the project (added by
#                                           the handler, `null` for domain limits).
#

default allow := false

# METADATA
# description: "`Admin` is allowed by default"
allow if {
	grant.anywhere("admin")
	service_delegation.write_access
}

allow if {
	input.credentials.is_admin
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
