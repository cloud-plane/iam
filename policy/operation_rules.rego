# METADATA
# title: Operation rules
# description: |
#   Which role, held where, permits an operation. The table is data: another
#   service supplies its operations here instead of writing a policy for each.
#
#   `actions` maps the name of an operation (`compute:server:delete`) to a list
#   of rules:
#
#     role       name of the role
#     on         where it has to be held: `system`, `domain` (the domain the
#                resource belongs to), `project` (the project it belongs to) or
#                `anywhere` (any resource, see `common.grant.anywhere`)
#     protected  optional, true for an operation that reveals a secret or
#                changes who can act as the user later: an application needs
#                `openstack:account` for it
#
#   The entrypoints `operation/show`, `list`, `create`, `update` and `delete`
#   read the operation from `input.target.operation` and the resource from
#   `input.target.resource` or `input.existing.resource`. An operation the
#   table does not know is refused.
package common.operation_rules

# No operation is built in: every service brings its own.
actions := {}
