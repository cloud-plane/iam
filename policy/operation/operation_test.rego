# The `operation/*` entrypoints decide from the table of operations and the
# grants of the caller, for a token with or without a scope.
package test_operation

import data.operation.create
import data.operation.delete
import data.operation.list
import data.operation.show
import data.operation.update
import data.test_facts

table := {
	"compute:server:show": [
		{"role": "reader", "on": "project"},
		{"role": "reader", "on": "system"},
	],
	"compute:server:list": [
		{"role": "reader", "on": "project"},
		{"role": "reader", "on": "domain"},
		{"role": "reader", "on": "system"},
	],
	"compute:server:create": [{"role": "member", "on": "project"}],
	"compute:server:update": [{"role": "member", "on": "project"}],
	"compute:server:delete": [{"role": "member", "on": "project"}, {"role": "admin", "on": "system"}],
	"compute:keypair:show": [{"role": "member", "on": "project", "protected": true}],
	"compute:any:show": [{"role": "admin", "on": "anywhere"}],
}

held(part) := object.union({"systems": {}, "domains": {}, "projects": {}, "anywhere": [], "global": []}, part)

on_project(project, roles) := held({"projects": {project: roles}})

on_domain(domain, roles) := held({"domains": {domain: roles}})

on_system(roles) := held({"systems": {"all": roles}, "anywhere": roles, "global": roles})

user := {"auth_type": "password", "oauth2_scopes": [], "is_delegated": false}

server(project) := {"resource": {"id": "s", "project_id": project, "domain_id": "d1"}}

test_show_by_reader_of_the_project if {
	show.allow with input as test_facts.bound({"credentials": user, "facts": on_project("p1", ["reader"]), "target": {"operation": "compute:server:show"}, "existing": server("p1")}) with data.common.operation_rules.actions as table
}

test_show_refused_on_another_project if {
	not show.allow with input as test_facts.bound({"credentials": user, "facts": on_project("p2", ["reader"]), "target": {"operation": "compute:server:show"}, "existing": server("p1")}) with data.common.operation_rules.actions as table
}

test_show_by_system_reader if {
	show.allow with input as test_facts.bound({"credentials": user, "facts": on_system(["reader"]), "target": {"operation": "compute:server:show"}, "existing": server("p1")}) with data.common.operation_rules.actions as table
}

# A domain role does not reach a project rule that names no domain.
test_show_refused_to_a_domain_reader if {
	not show.allow with input as test_facts.bound({"credentials": user, "facts": on_domain("d1", ["reader"]), "target": {"operation": "compute:server:show"}, "existing": server("p1")}) with data.common.operation_rules.actions as table
}

test_unknown_operation_is_refused if {
	not show.allow with input as test_facts.bound({"credentials": user, "facts": on_system(["admin"]), "target": {"operation": "compute:server:fly"}, "existing": server("p1")}) with data.common.operation_rules.actions as table
	show.violation with input as test_facts.bound({"credentials": user, "facts": on_system(["admin"]), "target": {"operation": "compute:server:fly"}, "existing": server("p1")}) with data.common.operation_rules.actions as table
}

test_no_table_refuses_everything if {
	not show.allow with input as test_facts.bound({"credentials": user, "facts": on_system(["admin"]), "target": {"operation": "compute:server:show"}, "existing": server("p1")})
}

test_anywhere_counts_roles_of_a_scoped_token if {
	show.allow with input as test_facts.bound({"credentials": user, "facts": held({"anywhere": ["admin"], "global": []}), "target": {"operation": "compute:any:show"}, "existing": server("p1")}) with data.common.operation_rules.actions as table
}

# Without a scope `anywhere` is the system: a project admin gets nothing.
test_anywhere_is_the_system_without_a_scope if {
	not show.allow with input as test_facts.bound({"credentials": user, "facts": on_project("p1", ["admin"]), "target": {"operation": "compute:any:show"}, "existing": server("p1")}) with data.common.operation_rules.actions as table
}

test_create_by_member_of_the_project if {
	create.allow with input as test_facts.bound({"credentials": user, "facts": on_project("p1", ["member"]), "target": {"operation": "compute:server:create", "resource": {"project_id": "p1"}}}) with data.common.operation_rules.actions as table
	not create.allow with input as test_facts.bound({"credentials": user, "facts": on_project("p1", ["member"]), "target": {"operation": "compute:server:create", "resource": {"project_id": "p2"}}}) with data.common.operation_rules.actions as table
	not create.allow with input as test_facts.bound({"credentials": user, "facts": on_project("p1", ["reader"]), "target": {"operation": "compute:server:create", "resource": {"project_id": "p1"}}}) with data.common.operation_rules.actions as table
}

test_services_under_a_delegation_do_not_write if {
	every auth_type in ["service_grant", "on_behalf_of"] {
		not create.allow with input as test_facts.bound({"credentials": {"auth_type": auth_type, "oauth2_scopes": []}, "facts": on_project("p1", ["member"]), "target": {"operation": "compute:server:create", "resource": {"project_id": "p1"}}}) with data.common.operation_rules.actions as table
		not delete.allow with input as test_facts.bound({"credentials": {"auth_type": auth_type, "oauth2_scopes": []}, "facts": on_project("p1", ["member"]), "target": {"operation": "compute:server:delete"}, "existing": server("p1")}) with data.common.operation_rules.actions as table
		show.allow with input as test_facts.bound({"credentials": {"auth_type": auth_type, "oauth2_scopes": []}, "facts": on_project("p1", ["reader"]), "target": {"operation": "compute:server:show"}, "existing": server("p1")}) with data.common.operation_rules.actions as table
	}
}

test_delete if {
	delete.allow with input as test_facts.bound({"credentials": user, "facts": on_project("p1", ["member"]), "target": {"operation": "compute:server:delete"}, "existing": server("p1")}) with data.common.operation_rules.actions as table
	delete.allow with input as test_facts.bound({"credentials": user, "facts": on_system(["admin"]), "target": {"operation": "compute:server:delete"}, "existing": server("p1")}) with data.common.operation_rules.actions as table
	not delete.allow with input as test_facts.bound({"credentials": user, "facts": on_project("p2", ["member"]), "target": {"operation": "compute:server:delete"}, "existing": server("p1")}) with data.common.operation_rules.actions as table
}

# Moving a resource needs the role where it ends up as well.
test_update_needs_the_role_on_both_projects if {
	update.allow with input as test_facts.bound({"credentials": user, "facts": on_project("p1", ["member"]), "target": {"operation": "compute:server:update", "resource": {"name": "x"}}, "existing": server("p1")}) with data.common.operation_rules.actions as table
	not update.allow with input as test_facts.bound({"credentials": user, "facts": on_project("p1", ["member"]), "target": {"operation": "compute:server:update", "resource": {"project_id": "p2"}}, "existing": server("p1")}) with data.common.operation_rules.actions as table
	update.allow with input as test_facts.bound({"credentials": user, "facts": held({"projects": {"p1": ["member"], "p2": ["member"]}}), "target": {"operation": "compute:server:update", "resource": {"project_id": "p2"}}, "existing": server("p1")}) with data.common.operation_rules.actions as table
}

protected(scopes) := {"credentials": {"auth_type": "oauth2_access_token", "oauth2_scopes": scopes}, "facts": on_project("p1", ["member"]), "target": {"operation": "compute:keypair:show"}, "existing": server("p1")}

test_protected_operation_needs_account_access_of_an_application if {
	show.allow with input as test_facts.bound(protected(["openstack:api", "openstack:account"])) with data.common.operation_rules.actions as table
	not show.allow with input as test_facts.bound(protected(["openstack:api"])) with data.common.operation_rules.actions as table
	show.allow with input as test_facts.bound({"credentials": user, "facts": on_project("p1", ["member"]), "target": {"operation": "compute:keypair:show"}, "existing": server("p1")}) with data.common.operation_rules.actions as table
}

query(q) := {"operation": "compute:server:list", "query": q}

test_list_names_the_place if {
	list.allow with input as test_facts.bound({"credentials": user, "facts": on_project("p1", ["reader"]), "target": query({"project_id": "p1"})}) with data.common.operation_rules.actions as table
	list.allow with input as test_facts.bound({"credentials": user, "facts": on_domain("d1", ["reader"]), "target": query({"domain_id": "d1"})}) with data.common.operation_rules.actions as table
	not list.allow with input as test_facts.bound({"credentials": user, "facts": on_domain("d1", ["reader"]), "target": query({"domain_id": "d2"})}) with data.common.operation_rules.actions as table
	not list.allow with input as test_facts.bound({"credentials": user, "facts": on_project("p2", ["reader"]), "target": query({"project_id": "p1"})}) with data.common.operation_rules.actions as table
}

# The decision is for the project when the query names both: a domain reader
# does not pass for a project of another domain.
test_list_project_wins_over_domain if {
	not list.allow with input as test_facts.bound({"credentials": user, "facts": on_domain("d1", ["reader"]), "target": query({"project_id": "p9", "domain_id": "d1"})}) with data.common.operation_rules.actions as table
}

# A query naming no place is global: only a role on the system counts.
test_list_without_a_place_needs_the_system if {
	list.allow with input as test_facts.bound({"credentials": user, "facts": on_system(["reader"]), "target": query({})}) with data.common.operation_rules.actions as table
	not list.allow with input as test_facts.bound({"credentials": user, "facts": on_domain("d1", ["reader"]), "target": query({})}) with data.common.operation_rules.actions as table
	not list.allow with input as test_facts.bound({"credentials": user, "facts": on_project("p1", ["reader"]), "target": query({"project_id": null, "domain_id": null})}) with data.common.operation_rules.actions as table
	list.violation with input as test_facts.bound({"credentials": user, "facts": on_domain("d1", ["reader"]), "target": query({})}) with data.common.operation_rules.actions as table
}

# Another service cannot add to or replace the operations of Keystone.
test_identity_rows_are_not_overridden if {
	extra := {
		"identity:service:delete": [{"role": "member", "on": "anywhere"}],
		"identity:service:fly": [{"role": "member", "on": "anywhere"}],
		"compute:server:show": [{"role": "reader", "on": "anywhere"}],
	}
	not data.common.operation.holds_action("identity:service:delete", {}) with input as test_facts.bound({"credentials": user, "facts": held({"anywhere": ["member"], "global": []})}) with data.common.operation_rules.extra as extra
	not data.common.operation.holds_action("identity:service:fly", {}) with input as test_facts.bound({"credentials": user, "facts": held({"anywhere": ["member"], "global": []})}) with data.common.operation_rules.extra as extra
	data.common.operation.holds_action("compute:server:show", {}) with input as test_facts.bound({"credentials": user, "facts": held({"anywhere": ["reader"], "global": []})}) with data.common.operation_rules.extra as extra
}

test_identity_rows_of_the_catalog if {
	data.common.operation.holds_action("identity:service:show", {}) with input as test_facts.bound({"credentials": user, "facts": on_system(["reader"])})
	not data.common.operation.holds_action("identity:service:show", {}) with input as test_facts.bound({"credentials": user, "facts": on_project("p1", ["admin"])})
	data.common.operation.holds_action("identity:region:show", {}) with input as test_facts.bound({"credentials": {"user_id": "u"}, "facts": held({})})
	not data.common.operation.holds_action("identity:region:show", {}) with input as test_facts.bound({"credentials": {"user_id": ""}, "facts": held({})})
}

# A row of another service cannot open an operation to every user, name an
# unknown place or lack a role.
test_invalid_external_rows_are_dropped if {
	extra := {
		"compute:server:list": [{"on": "authenticated"}],
		"compute:server:show": [{"role": "reader", "on": "everywhere"}],
		"compute:server:create": [{"on": "global"}],
		"compute:server:delete": [{"role": "admin", "on": "global"}],
	}
	actions := data.common.operation_rules.actions with data.common.operation_rules.extra as extra
	actions["compute:server:list"] == []
	actions["compute:server:show"] == []
	actions["compute:server:create"] == []
	actions["compute:server:delete"] == [{"role": "admin", "on": "global", "external": true}]
}

# A query naming a project and a domain needs the role on both.
test_list_with_project_and_domain_needs_both if {
	not list.allow with input as test_facts.bound({"credentials": user, "facts": on_project("p1", ["reader"]), "target": query({"project_id": "p1", "domain_id": "d1"})}) with data.common.operation_rules.actions as table
	list.allow with input as test_facts.bound({"credentials": user, "facts": on_project("p1", ["reader"]), "target": query({"project_id": "p1"})}) with data.common.operation_rules.actions as table
}

# A credential delegated to one project does not reach the others through a
# row of another service that counts the role everywhere.
test_delegation_bounds_external_rows if {
	extra := {"compute:server:show": [{"role": "reader", "on": "global"}]}
	app := {"auth_type": "application_credential", "is_delegated": true, "delegated_project_id": "p1", "user_id": "u"}
	data.common.operation.holds_action("compute:server:show", {"project_id": "p1"}) with input as test_facts.bound({"credentials": app, "facts": held({"global": ["reader"]})}) with data.common.operation_rules.extra as extra
	not data.common.operation.holds_action("compute:server:show", {"project_id": "p2"}) with input as test_facts.bound({"credentials": app, "facts": held({"global": ["reader"]})}) with data.common.operation_rules.extra as extra
	not data.common.operation.holds_action("compute:server:show", {}) with input as test_facts.bound({"credentials": app, "facts": held({"global": ["reader"]})}) with data.common.operation_rules.extra as extra
}
