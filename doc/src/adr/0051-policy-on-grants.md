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
3. **`anywhere`** is the roles of a scoped token, and the system roles without a
   scope. Global administration and reading of a scopeless token needs a system
   role.
4. **Listings** are decided on the query parameters. The policy declares
   `filters`, the parameters the listing is limited to; this replaces the
   `can_see_other_domain_resources` flag the handler interpreted afterwards.
5. **Operations of other services** are data: `operation/{show,list,create,
   update,delete}` decide from `common.operation_rules.actions` (action to
   role and place). The role to operation mapping is OPA data, so no service
   checks a role itself.
6. A new policy must not read `input.credentials.roles`. A test fails for it;
   legacy files are listed and the list only shrinks.

## Consequences

- A user with `admin` on one project loses global operations with a scopeless
  token. That is intended.
- A Keystone that sends no facts is denied by these policies: upgrade Keystone
  first.
- Facts hold names only. The domain-specific role leak (a domain role implied by
  a domain role reaching the token roles without its domain) must be fixed
  before domain roles are named like global ones.
- Tokens whose scope is bound from the header in handlers not yet converted keep
  `anywhere` as the roles of that scope.
- How a service delivers its table of operations to Keystone is open.
