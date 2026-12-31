# METADATA
# description: |
#   Relations of the subject, read from the facts passed in `input.facts`:
#
#     systems   {id: [role]} held on systems, `all` being the whole system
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
#   Without `input.facts` the subject holds no role.
package common.grant

# A role on the scope of the token, on its resources.
anywhere(role) if role in input.facts.anywhere

# A role on every resource: asked by the rules of global operations.
global(role) if role in input.facts.global

# The whole system.
system(role) if role in input.facts.systems.all

# One system: a role on the whole system covers it.
system_of(role, id) if role in input.facts.systems[id]

system_of(role, _) if system(role)

domain(role, id) if role in input.facts.domains[id]

project(role, p) if role in input.facts.projects[p.id]

any_on_project(p) if count(input.facts.projects[p.id]) > 0

any_on_domain(id) if count(input.facts.domains[id]) > 0

# Any role on the system.
system_any if count(input.facts.systems.all) > 0
