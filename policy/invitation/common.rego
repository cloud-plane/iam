package common.invitation

# Invitations extend standing human membership, so a delegated chain (trust,
# application credential, service grant) or an actor-bound token never
# manages them.
not_delegated if {
	not input.credentials.is_delegated
	object.get(input.credentials, "actor", null) == null
	object.get(input.credentials, "service_grant_id", null) == null
}

is_admin if {
	not_delegated
	"admin" in input.credentials.roles
}

is_domain_manager(domain_id) if {
	not_delegated
	"manager" in input.credentials.roles
	input.credentials.domain_id != null
	input.credentials.domain_id == domain_id
}

# The provider re-checks the caller's current assignments on the domain, so
# this is the coarse gate only.
may_manage(domain_id) if is_admin

may_manage(domain_id) if is_domain_manager(domain_id)
