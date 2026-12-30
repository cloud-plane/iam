# Illustration only: Keystone has no networks. A network is visible to readers
# of its project and of the projects it is shared with (Neutron RBAC).
package network.show

import data.common.grant

default allow := false

allow if grant.project("reader", input.existing.network.owner)

allow if {
	some share in input.existing.network.rbac
	share.action == "access_as_shared"
	shared_with_subject(share.target_project)
}

shared_with_subject("*") if grant.anywhere("reader")

shared_with_subject(id) if grant.project("reader", {"id": id})
