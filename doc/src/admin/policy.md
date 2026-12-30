# API Policy Enforcement

API policy is implemented using the
[Open Policy Agent (OPA)](https://openpolicyagent.org). It is a very powerful
tool and allows implementing policies much more complex than what the
`oslo.policy` would ever allow. The `policy` folder contain default policies.
They can be overloaded by the deployment.

Policies can also be evaluated in-process with `regorus` (experimental): set
`[api_policy] engine = regorus` and `regorus_policies_path`, and build keystone
with the `regorus` feature. There is no OPA process then. Send `SIGHUP` to
reload the policies; a failed reload keeps the previous ones.

OPA can be integrated into Keystone in 2 ways:

- HTTP. This is a default and recommended way of integrating applications with
  the OPA. Usually the OPA process is started as a side car container to keep
  network latencies as low as possible. Policies themselves are bundled into the
  container which OPA process is capable of downloading and even periodically
  refreshing. It can be started as
  `opa run -s --log-level debug tools/opa-config.yaml`. Alternatively the OPA
  process can itself run in the container in which case the configuration file
  should be mounted as a volume and referred from the entrypoint.

- WASM. Policies can be built into a WASM binary module. This method does not
  support feeding additional data and dynamic policy reload as of now.
  Unfortunately there is also a memory access violation error in the `wasmtime`
  crate happening for the big policy files. The investigation is in progress, so
  it is preferred not to rely on this method anyway. While running OPA as a WASM
  eliminates any networking communication, it heavily reduces feature set. In
  particular hot policy reload, decision logging, external calls done by the
  policies themselves are not possible by design. Using this way of policy
  enforcement requires `wasm` feature enabled.

All the policies currently are using the same policy names and definitions as
the original Keystone to keep the deviation as less as possible. For the newly
added APIs this is not anymore the case.

With the Open Policy Agent it is not only possible to define a decision (allowed
or forbidden), but also to produce additional information describing i.e. reason
of the request refusal. This is currently being used by the policies by defining
an array of "violation" objects explaining missing permissions.

Sample policy for updating the federated IDP mapping:

```rego
package identity.mapping_update

# update mapping.

default allow := false

allow if {
	"admin" in input.credentials.roles
}

allow if {
	own_mapping
	"manager" in input.credentials.roles
}

own_mapping if {
	input.target.domain_id != null
	input.target.domain_id == input.credentials.domain_id
}

violation contains {"field": "domain_id", "msg": "updating mapping for other domain requires `admin` role."} if {
	identity.foreign_mapping
	not "admin" in input.credentials.roles
}

violation contains {"field": "role", "msg": "updating global mapping requires `admin` role."} if {
	identity.global_mapping
	not "admin" in input.credentials.roles
}

violation contains {"field": "role", "msg": "updating mapping requires `manager` role."} if {
	identity.own_mapping
	not "member" in input.credentials.roles
}
```

As can be guessed such policy would permit the API request when `admin` role is
present in the current credentials roles or the mapping in scope is owned by the
domain the user is currently scoped to with the `manager` role.`

## List operation

All query parameters are passed into the policy engine to be provide capability
of making decision based on the parameters passed. For example an admin user may
specify `domain_id` parameter when the current authentication scope is not
matching the given `domain_id` or a user with the `manager` role being able to
list shared federated identity providers.

Policy is being evaluated before the real data is being fetched from the
backend.

## Show operation

Policy evaluation for GET operations on the resource are executed with the
requested entity in the scope. This allows policy to deny the operation if the
user requested resource it is should not have access to. This means that 404
error may be raised before the validation of whether the user is allowed to
perform such operations.

## Create operation

Resource creation operation would pass the whole object to be created in the
context to the policy enforcement engine.

## Update operation

For the update operation the context contain the current state of the resource
and the new one. This allows defining policies preventing resource update upon
certain conditions (i.e. when tag "locked" is added).

## Delete operation

Resource deletion also passes the current resource state in the context to allow
comprehensive logic.

## Access by services acting for a user

A service holding a service grant or on-behalf-of token
([service grants](features/service-grants.md)) may only read, whatever roles the
delegation carries, so that it can never create lasting access as the user.
**Only the policy enforces this.** Each default policy declares in its package
`METADATA` what it does, and every `allow` rule of a `write` has the condition:

```rego
# METADATA
# custom:
#   operation: write
package identity.widget.delete

import data.common.service_delegation

default allow := false

allow if {
	"admin" in input.credentials.roles
	service_delegation.write_access
}

violation contains service_delegation.refusal if service_delegation.delegated_service
```

The last line tells a refused service why.

| `operation` | Service acting for a user |
| ----------- | ------------------------- |
| `read`      | may do what its roles do  |
| `write`     | is refused                |

`write` means closed to services. Some policies that only read, such as reading
an EC2 credential or the limit enforcement model, are declared `write` for that
reason. Declaring one `read` opens it to services, so treat that as a change of
access, not as a correction.

As with `account_access`, the metadata is a declaration that Keystone does not
read. **A rule without the condition is open to services.** Keep
`service_delegation.write_access` in the rules of a policy you override, and
update older policy bundles together with Keystone.

## Access by applications

A user's `openstack:api` token lets an application act as that user. Operations
that reveal a secret, or change who can act as the user later, additionally
require the `openstack:account` scope
([ADR 0049](../adr/0049-oauth2-jwt-as-keystone-token.md)). **Only the policy
enforces this.** Keystone itself passes the granted scopes as
`input.credentials.oauth2_scopes` and decides nothing.

### The `account_access` metadata

Every default policy declares in its package `METADATA` which kind it is:

```rego
# METADATA
# custom:
#   account_access: required
package identity.credential.delete

import data.common.user_access_token

default allow := false

allow if {
	"admin" in input.credentials.roles
	user_access_token.account_access
}
```

| Value         | Application without `openstack:account`                   |
| ------------- | --------------------------------------------------------- |
| `required`    | is refused                                                |
| `conditional` | is refused for some requests, as described in the policy  |
| `open`        | may do what the user may                                  |

`user_access_token.account_access` holds for every credential that is not an
application, and for an application granted `openstack:account`.

The metadata is a declaration, **not** a control: Keystone does not read it.
Declaring `required` protects nothing unless every `allow` rule of the policy has
the condition.

### Roles by place (`input.facts`)

Policies read the subject's roles from `input.facts` through `common.grant`,
not from `input.credentials.roles`. `input.facts` holds role names, with groups,
implied roles, inheritance and the bounds of a delegation already applied:

| key        | content                                                          |
| ---------- | ---------------------------------------------------------------- |
| `system`   | roles held on the system                                         |
| `domains`  | `{domain id: [role]}` for the domains the resource sits in       |
| `projects` | `{project id: [role]}` for the projects the resource sits in     |
| `anywhere` | roles of the scope of a token, on its own resources; the system roles for a token with no scope |
| `global` | roles counting on every resource (system roles for a user access token) |

A policy relates the resource to its project and domain and asks
`grant.system(role)`, `grant.domain(role, id)`, `grant.project(role, project)`
or `grant.anywhere(role)`. A user's own access token has no scope: the handler
names where the resource sits and Keystone resolves the roles on the system and
there. A role on one project then does not open a global operation: global
administration and global reading need a role on the system.

Keystone fills `input.facts` for a user's own access token without a scope in
one place, `ScopelessFacts`, wrapped around the policy enforcer. It reads the
domains and projects out of `input.target` and `input.existing` (the keys
`domain_id`, `project_id`, `tenant_id`, `domain.id`, `project.id` and the
`scope.domain.id` and `scope.project.id` query keys of a role assignment
listing), resolves the roles of the user live on the system and on them, and
passes those. A caller can only name a place by naming a resource in it. A place
that does not exist holds nothing and at most 64 places are read for one
decision. A resource that carries none of these keys, such as one identified
only by its owner, is decided on the system roles and the policy's own owner
rules.

A new policy must not read `input.credentials.roles` or `.system`. A test in
`crates/policy-regorus` fails for a file that does, and lists the legacy files
that still do, so the list only shrinks.

**Upgrading.** OPA policies are deployed separately. When `input.facts` is
missing (an older Keystone), `common.grant` derives them from the roles of the
credentials, as the new Keystone does for a scoped token, so a rolling upgrade
keeps working. A scopeless user token gets no role from an older Keystone.

`global` holds the roles that count on every resource (admin rules use it).
For a password or application credential token it equals the roles of the
scope; for a user's own access token it is the system roles. Rows of other
services in `data.services.operation_rules` are validated and the table is OPA
data: do not expose OPA's management API to anyone who may not change policy.

### Limiting a listing (`filters`)

A listing policy decides on the query parameters the caller sent and the grants
it holds. It declares `filters`, an object of the parameters the listing is
limited to, for example `{"domain_id": "d1"}`; an empty object leaves it as
asked. A policy that declares none limits the listing to the domain of the
caller. `common.list_filters.own_domain(name)` implements the usual rule: a
caller who is an administrator or reads the system sees every domain, anyone
else the own one. A domain the query names is judged by `allow`, so asking for
a foreign one is refused.

### Operations of other services (`operation/*`)

Another service does not need a policy per operation. The entrypoints
`operation/show`, `list`, `create`, `update` and `delete` decide from a table in
`common.operation_rules.actions`:

```rego
actions := {
	"compute:server:show": [
		{"role": "reader", "on": "project"},
		{"role": "reader", "on": "system"},
	],
	"compute:server:delete": [{"role": "member", "on": "project"}],
}
```

The request names the operation in `input.target.operation` and the resource in
`input.existing.resource` (`show`, `update`, `delete`) or `input.target.resource`
(`create`, `update`), with its `domain_id` and `project_id`. A listing passes the
query in `input.target.query`: a `project_id` or `domain_id` needs the role on
it, a query naming neither needs the role on the system, and nothing is
narrowed silently. A rule with `"protected": true` needs `openstack:account` of
an application. An operation missing from the table is refused. Services acting
under a delegation never reach `create`, `update` or `delete`.

Keystone's own operations are rows of the same table (`identity:<resource>:<action>`),
which the `identity/*` policies read through `operation.holds_action`. The
region, service, endpoint and endpoint group policies are converted: who may do
what is in `common.operation_rules.identity` and the policy keeps only the
cases a row cannot express (the cloud administrator flag, the delegation
guard). A row `{"on": "authenticated"}` needs a user and no role.

Rows of other services go in `data.services.operation_rules`. Rows named
`identity:*` there are ignored, so a service cannot change what Keystone allows.
The table of other services is empty by default. How a service supplies its
operations is not decided yet; it is data, so a deployment may overlay it.

### Custom and overridden policies

When you override a default policy, or keep an older bundle:

- Keep `user_access_token.account_access` in every `allow` rule of a policy
  declared `required`, including rules you add. A rule without it is open to
  applications.
- For a new policy, decide which kind it is and declare it. If it reveals a
  secret, or changes who can act as the user, use `required`.
- The repository tests check the policies in its own `policy` folder only. Test
  your overrides with an application token, for example:

```rego
test_application_needs_account_scope if {
	app := {
		"auth_type": "oauth2_access_token",
		"oauth2_scopes": ["openstack:api"],
		"roles": ["admin"],
	}
	not delete.allow with input as {"credentials": app}
}
```

To list the policies of a kind:

```console
opa inspect -a -f json policy | jq -r '.annotations[]
  | select(.annotations.custom.account_access == "required")
  | [.path[1:][].value] | join("/")'
```
