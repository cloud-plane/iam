# METADATA
# description: |
#   The query parameters a listing is limited to, decided from the query and
#   the grants of the caller.
#
#   A listing policy declares `filters`, the handler applies it: an empty
#   object leaves the listing as asked, `{"domain_id": "<id>"}` limits it to
#   that domain. A policy that declares no `filters` limits the listing to the
#   domain of the caller.
package common.list_filters

import data.common.grant

# The caller lists resources of any domain: a cloud administrator or a reader
# of the system.
cross_domain if input.credentials.is_admin

cross_domain if grant.anywhere("admin")

cross_domain if grant.system("reader")

# The listing asks for no domain and the caller may not look at other ones: it
# runs on the domain of the caller.
own_domain(name) := {"domain_id": input.credentials.user_domain_id} if {
	not cross_domain
	object.get(input.target, [name, "domain_id"], null) == null
	input.credentials.user_domain_id != null
}

# The caller may look at any domain, or named one: nothing is added.
own_domain(_) := {} if {
	cross_domain
}

own_domain(name) := {} if {
	object.get(input.target, [name, "domain_id"], null) != null
}
