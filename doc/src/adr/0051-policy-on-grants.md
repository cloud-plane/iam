# 51. Policy decisions on grants

Date: 2026-12-30

## Status

Proposed

## Context

A policy read `input.credentials.roles`: the roles a token carries on its scope.
A user's own access token has no scope and no roles (ADR 0049), and a request
names the target it works on with `OpenStack-Target`. A role on one project
must not open a global operation, and other services need to describe their
operations to the policy engine without writing Rego for each.

## Decision

1. **Roles by place.** Keystone sends `input.facts`: role names on the system, on
   each domain and project the resource sits in, and `anywhere`. Groups, implied
   roles, inheritance and delegation bounds are applied by the assignment
   resolver, so there is one implementation of them. Policies relate the resource
   to those places through `common.grant`.
2. **Scoped tokens** get facts derived from the roles of their scope without a
   query. **A user's own access token** gets the roles resolved live on the
   system and on the places the handler names, in one batched provider call. The
   target header never grants: it narrows a listing or agrees with the stored
   resource. A chain bounded by a trust, application credential or token
   restriction gets no facts without a scope.
3. **`anywhere`** is the roles of the scope of a token, counted on the
   resources of that scope, and the system roles without a scope. **`global`**
   is the roles that count on every resource: for a password or application
   credential token the roles of its scope (the old behaviour of `admin`), for
   a user's own access token the system roles only. Global administration and
   reading are decided on `global`, so a header bound token cannot administer
   outside its target.
4. **Listings** are decided on the query parameters. The policy declares
   `filters`, the parameters the listing is limited to; this replaces the
   `can_see_other_domain_resources` flag the handler interpreted afterwards.
5. **Operations of other services** are data: `operation/{show,list,create,
   update,delete}` decide from `common.operation_rules.actions` (action to
   role and place). The role to operation mapping is OPA data, so no service
   checks a role itself.
6. No policy reads `input.credentials.roles` or `.system`; a test fails for it.
   Only `common.grant` reads them, to derive facts when `input.facts` is absent
   (an older Keystone), so a rolling upgrade does not deny every request. A
   test pins the derived facts to the ones Keystone sends.
7. Rows of other services are validated: a row needs a role and a place that
   counts it (`system`, `domain`, `project`, `global`, `anywhere`); `authenticated`
   and unknown places are dropped, and `identity:*` rows are ignored. Under a delegation, a row that counts a role
   `anywhere` or `global` holds only on the project the delegation is bound to. OPA's
   management API must not be reachable by anyone who may not change policy,
   since the table is OPA data.

## Consequences

- A user with `admin` on one project loses global operations with a scopeless
  token. That is intended.
- A Keystone that sends no facts is served from the roles of its credentials,
  as before.
- Facts hold names only. Domain-specific roles never reach the token roles or the
  effective assignments, also when implied by another role.
- A system reader (or the cloud administrator flag) lists across domains in the
  identity provider, mapping ruleset and k8s instance listings, which main
  limited to `admin`. A caller without a domain sees an empty own-domain listing.
- A token restriction made by a member stays in the user's domain.
- A scopeless token costs one batched role lookup per decision, for the places
  the request names; policies of resources without a place do not need it.
- How a service delivers its table of operations to Keystone is open.
