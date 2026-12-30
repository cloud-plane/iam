# METADATA
# description: |
#   Relations of the subject, read from the facts passed in `input.facts`:
#
#     system    [role] held on the system
#     domains   {id: [role]} held on the domains asked about
#     projects  {id: [role]} held on the projects asked about
#     anywhere  [role] counting on any resource: the token roles of a scoped
#               token, the system roles without a scope
#
#   Groups, implied roles, inheritance and delegation bounds are already
#   applied. A policy relates the resource to its project and domain, and asks
#   here: it never reads `input.facts` itself.
#
#   Keystone has to send `input.facts`: with an older one these helpers match
#   nothing, so upgrade Keystone before the policies.
package common.grant

# A role on anything at all.
anywhere(role) if role in input.facts.anywhere

system(role) if role in input.facts.system

domain(role, id) if role in input.facts.domains[id]

project(role, p) if role in input.facts.projects[p.id]

any_on_project(p) if count(input.facts.projects[p.id]) > 0

any_on_domain(id) if count(input.facts.domains[id]) > 0

# Any role on the system.
system_any if count(input.facts.system) > 0
