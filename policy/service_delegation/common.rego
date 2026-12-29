# METADATA
# title: Service delegation helper
# description: >
#   Shared predicate for tokens of a service acting for a user: a service grant
#   or an on-behalf-of chain (ADR 0036 section 8.1). Such a service may only
#   read, whatever roles the delegation carries, so that it can never create
#   lasting access as the user. Every `allow` rule of a policy declared
#   `operation: write` requires `write_access`.
package common.service_delegation

# METADATA
# description: The caller is not a service acting under a delegation.
write_access if not delegated_service

delegated_service if input.credentials.auth_type in {"service_grant", "on_behalf_of"}

# METADATA
# description: "Violation a policy declared `operation: write` reports to a service."
refusal := {"msg": "service delegation tokens are limited to read operations."}
