# The facts the enforcer derives for a token bound to a scope.
package test_facts

# An input that carries its own facts keeps them.
bound(i) := i if i.facts

bound(i) := object.union(i, {"facts": facts(object.get(i, "credentials", {}))}) if not i.facts

facts(creds) := {
	"system": [r | some r in object.get(creds, "roles", []); object.get(creds, "system", null) == "all"],
	"domains": places(creds, "domain_id"),
	"projects": places(creds, "project_id"),
	"anywhere": object.get(creds, "roles", []),
}

places(creds, key) := {id: object.get(creds, "roles", []) |
	id := creds[key]
	is_string(id)
}
