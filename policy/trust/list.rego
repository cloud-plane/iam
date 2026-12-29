# METADATA
# custom:
#   account_access: open
#   operation: read
# title: List trusts
# description: Policy for listing trusts
package identity.trust.list

# List trusts.
#
# The `input.target.trust` contains query parameters.
#
# The `input.existing` is null
#
# This is only the first of the two policy checks required to list trusts
# safely (ADR 0019 §2 pattern, CVE-2019-19687): the API layer additionally
# re-enforces `identity/trust/show` against every individual record before
# returning it, so this rule only needs to gate who may attempt a list at
# all -- the trustor/trustee narrowing happens entirely in that per-item
# re-check.
#
default allow := false

allow if {
	"admin" in input.credentials.roles
}

allow if {
	input.credentials.is_admin
}

allow if {
	"reader" in input.credentials.roles
	input.credentials.system == "all"
}

# METADATA
# description: "Any authenticated member may attempt to list; the per-item `identity/trust/show` re-check narrows the result to trusts they are the trustor or trustee of."
allow if {
	"member" in input.credentials.roles
}

# METADATA
# description: "A caller may list the trusts they delegated (`trustor_user_id` filter equal to the caller), as Python `identity:list_trusts_for_trustor`."
allow if {
	input.target.trust.trustor_user_id == input.credentials.user_id
}

# METADATA
# description: "A caller may list the trusts delegated to them (`trustee_user_id` filter equal to the caller), as Python `identity:list_trusts_for_trustee`."
allow if {
	input.target.trust.trustee_user_id == input.credentials.user_id
}
