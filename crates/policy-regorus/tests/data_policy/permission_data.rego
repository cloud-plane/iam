# METADATA
# description: |
#   Action to accepted roles. Keystone's own actions, and those of a made up
#   compute service, which would push its list instead of writing rules.
package common.permission_data

actions := {
	"identity:user:show": [
		{"role": "admin", "on": "anywhere"},
		{"role": "reader", "on": "system"},
		{"role": "reader", "on": "domain"},
	],
	"identity:user:list": [
		{"role": "admin", "on": "anywhere"},
		{"role": "reader", "on": "system"},
		{"role": "reader", "on": "domain"},
	],
	"identity:project:list": [
		{"role": "admin", "on": "anywhere"},
		{"role": "reader", "on": "system"},
		{"role": "reader", "on": "domain"},
	],
	"compute:server:show": [
		{"role": "reader", "on": "project"},
		{"role": "reader", "on": "system"},
	],
	"compute:server:delete": [{"role": "member", "on": "project"}],
}
