# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for showing the service catalog
package identity.auth.catalog.show

# Show the service catalog.
#
# Request (no query parameters):
#   input.target   is null
#   input.existing is null
#
# The catalog lists enabled services and endpoints. This matches python
# keystone, which allows `identity:get_auth_catalog` to any authenticated user.
# The project-scoped token requirement (403 otherwise) is an API contract
# enforced by the handler before this policy is evaluated.
default allow := true
