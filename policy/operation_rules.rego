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
#                resource belongs to), `project` (the project it belongs to),
#                `global` (any resource, see `common.grant.global`) or
#                `anywhere` (the scope of the token, see `common.grant.anywhere`)
#     protected  optional, true for an operation that reveals a secret or
#                changes who can act as the user later: an application needs
#                `openstack:account` for it
#
#   The entrypoints `operation/show`, `list`, `create`, `update` and `delete`
#   read the operation from `input.target.operation` and the resource from
#   `input.target.resource` or `input.existing.resource`. An operation the
#   table does not know is refused.
package common.operation_rules

# Rows another service brings. Rows named `identity:*` are ignored: those are
# Keystone's own, below.
extra := data.services.operation_rules

default extra := {}

# Rows of other services. Only a row that names a role and a place that
# counts it is kept: a row opening the operation to every user
# (`authenticated`), or one that names an unknown place, is dropped, so a
# table cannot grant more than a role does. Keystone's own `identity:*`
# actions are not taken from here.
external := {action: valid |
	some action, rules in extra
	not startswith(action, "identity:")
	valid := [object.union(rule, {"external": true}) |
		some rule in rules
		_valid_row(rule)
	]
}

_valid_row(rule) if {
	is_string(rule.role)
	rule.role != ""
	rule.on in {"system", "domain", "project", "global", "anywhere"}
}

identity := {
	"identity:region:show": [{"on": "authenticated"}],
	"identity:region:list": [{"on": "authenticated"}],
	"identity:region:create": [{"role": "admin", "on": "global"}],
	"identity:region:update": [{"role": "admin", "on": "global"}],
	"identity:region:delete": [{"role": "admin", "on": "global"}],
	"identity:service:show": _read,
	"identity:service:list": _read,
	"identity:service:create": _write,
	"identity:service:update": _write,
	"identity:service:delete": _write,
	"identity:endpoint:show": _read,
	"identity:endpoint:list": _read,
	"identity:endpoint:create": _write,
	"identity:endpoint:update": _write,
	"identity:endpoint:delete": _write,
	"identity:endpoint_group:show": _read,
	"identity:endpoint_group:list": _read,
	"identity:endpoint_group:create": _write,
	"identity:endpoint_group:update": _write,
	"identity:endpoint_group:delete": _write,
}

# Read by an administrator or a reader of the system.
_read := [
	{"role": "admin", "on": "global"},
	{"role": "reader", "on": "system"},
]

_write := [{"role": "admin", "on": "global"}]

# The identity rows win over any other.
actions := object.union(external, identity)
