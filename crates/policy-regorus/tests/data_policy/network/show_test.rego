package test_network_show

import data.network.show

facts := {"projects": {"mine": ["reader"]}, "anywhere": ["reader"]}

network(owner, rbac) := {"facts": facts, "existing": {"network": {"owner": {"id": owner}, "rbac": rbac}}}

shared(target, action) := [{"target_project": target, "action": action}]

test_own_network if show.allow with input as network("mine", [])

test_foreign_network_is_hidden if not show.allow with input as network("other", [])

test_shared_with_my_project if show.allow with input as network("other", shared("mine", "access_as_shared"))

test_shared_with_everyone if show.allow with input as network("other", shared("*", "access_as_shared"))

test_shared_with_somebody_else if not show.allow with input as network("other", shared("third", "access_as_shared"))

test_external_is_not_shared if not show.allow with input as network("other", shared("mine", "access_as_external"))
