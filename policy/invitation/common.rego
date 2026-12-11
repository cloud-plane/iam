package common.invitation

# Invitations extend standing human membership, so a delegated chain (trust,
# application credential, service grant) or an actor-bound token never
# manages them.
not_delegated if {
	not input.credentials.is_delegated
	object.get(input.credentials, "actor", null) == null
	object.get(input.credentials, "service_grant_id", null) == null
}

# An admin is bound to the target domain like a manager, or holds the
# system scope. An admin role on an unrelated project or domain gives no
# access to another domain's invitations.
is_admin(domain_id) if {
	not_delegated
	"admin" in input.credentials.roles
	input.credentials.system == "all"
}

is_admin(domain_id) if {
	not_delegated
	"admin" in input.credentials.roles
	input.credentials.domain_id != null
	input.credentials.domain_id == domain_id
}

is_domain_manager(domain_id) if {
	not_delegated
	"manager" in input.credentials.roles
	input.credentials.domain_id != null
	input.credentials.domain_id == domain_id
}

# Create re-checks the caller's current assignments on the domain in the
# provider. Show, list and revoke rest on this rule alone.
may_manage(domain_id) if is_admin(domain_id)

may_manage(domain_id) if is_domain_manager(domain_id)
