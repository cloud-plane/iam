# METADATA
# custom:
#   account_access: open
#   operation: read
# description: Policy for listing domains the authentication have access to
package identity.auth.domain.list

# List domains the authentication have access to.
#
# Request (no query parameters):
#   input.target   is null
#   input.existing is null
#
# The result is derived server-side from the caller's own role assignments
# (direct and through groups), never from the token scope, so every
# authenticated caller may ask for it. This matches python keystone, which
# allows `identity:get_auth_domains` (like `get_auth_projects` and
# `get_auth_catalog`) to any authenticated user because it only lists what
# the subject already has access to.
default allow := true
