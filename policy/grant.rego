# METADATA
# description: |
#   Relations of the subject, read from the facts passed in `input.facts`:
#
#     system    [role] held on the system
#     domains   {id: [role]} held on the domains asked about
#     projects  {id: [role]} held on the projects asked about
#     anywhere  [role] of the scope of a token, counted on its resources: the
#               token roles of a scoped token, the system roles without a scope
#     global    [role] counting on every resource, for the global operations:
#               the token roles of a scoped token (an administrator of any
#               project is a cloud administrator, as it was), the system roles
#               of a user's own access token
#
#   Groups, implied roles, inheritance and delegation bounds are already
#   applied. A policy relates the resource to its project and domain, and asks
#   here: it never reads `input.facts` or the roles of the token itself.
#
#   A Keystone older than these policies sends no `input.facts`. Then the facts
#   are those of the scope of the token, taken from `input.credentials`, as the
#   current Keystone derives them for a token with a scope. A token without a
#   scope holds nothing there. The fallback exists for the upgrade and can be
#   removed once every Keystone sends the facts.
package common.grant

_sent := object.get(input, "facts", null)

facts := _sent if is_object(_sent)

facts := derived if not is_object(_sent)

# The facts of a token bound to the scope in `input.credentials`.
derived := {
	"system": system_roles,
	"domains": places("domain_id"),
	"projects": places("project_id"),
	"anywhere": _roles,
	"global": global_roles,
}

_roles := object.get(input.credentials, "roles", [])

system_roles := [r | some r in _roles; object.get(input.credentials, "system", null) == "all"]

# A user's own access token bound with `OpenStack-Target` counts only its
# system roles on every resource.
global_roles := system_roles if object.get(input.credentials, "auth_type", "") == "oauth2_access_token"

global_roles := _roles if object.get(input.credentials, "auth_type", "") != "oauth2_access_token"

places(key) := {id: _roles |
	id := input.credentials[key]
	is_string(id)
}

# A role on the scope of the token, on its resources.
anywhere(role) if role in facts.anywhere

# A role on every resource: asked by the rules of global operations.
global(role) if role in facts.global

system(role) if role in facts.system

domain(role, id) if role in facts.domains[id]

project(role, p) if role in facts.projects[p.id]

any_on_project(p) if count(facts.projects[p.id]) > 0

any_on_domain(id) if count(facts.domains[id]) > 0

# Any role on the system.
system_any if count(facts.system) > 0
