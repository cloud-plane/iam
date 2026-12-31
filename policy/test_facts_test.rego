# The input a handler sends for a token bound to a scope: the roles of the
# scope, held where the scope is.
package test_facts

# An input that carries its own facts keeps them.
bound(i) := i if i.facts

bound(i) := object.union(i, {"facts": facts(object.get(i, "credentials", {}))}) if not i.facts

facts(creds) := {
	"systems": places(creds, "system"),
	"domains": places(creds, "domain_id"),
	"projects": places(creds, "project_id"),
	"anywhere": object.get(creds, "roles", []),
	"global": global_roles(creds),
}

global_roles(creds) := [r | some r in object.get(creds, "roles", []); object.get(creds, "system", null) == "all"] if {
	object.get(creds, "auth_type", "") == "oauth2_access_token"
}

global_roles(creds) := object.get(creds, "roles", []) if object.get(creds, "auth_type", "") != "oauth2_access_token"

places(creds, key) := {id: object.get(creds, "roles", []) |
	id := creds[key]
	is_string(id)
}
