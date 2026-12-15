# Pluggable delegation

| Field    | Value                                                                       |
| -------- | --------------------------------------------------------------------------- |
| Status   | Draft skeleton                                                              |
| Roadmap  | [Track D](../roadmap.md#track-d)                                            |
| Class    | S-lib ([classification](../index.md#classifying))                           |
| Rules    | R2, R8                                                                      |
| Upstream | [keystone-specs change 1011888] (auth-delegation library)                   |
| Owners   | Library: TBD. `trust` backend: TBD. `service_grant`, `on_behalf_of`: IAM    |

## Summary

Services that act for a user after the user's token expires stop calling the
trust API directly and use a delegation library with pluggable backends.
Keystone deployments use the `trust` backend. IAM deployments use service grants
and on-behalf-of exchange. Moving a deployment from one mechanism to the other
becomes a configuration change, not a migration in every service.

The library itself is specified upstream in [keystone-specs change 1011888].
This page does not repeat that spec. It records how the library fits the
co-existence rules and what IAM has to deliver for it.

## Problem

Heat, Glance, Magnum, Mistral, Senlin, Aodh and Trove each integrate directly
with trusts. Replacing trusts with service grants
([ADR 0036](../../adr/0036-service-delegation.md)) would otherwise mean a
separate migration in each of them, and a deployment that stays on Keystone
would still need trusts. A direct migration to grants is an IAM-only dependency
for every one of those services, which R2 does not allow.

## Scope and non-goals

In scope: the split of responsibilities between the library, Keystone and IAM;
what IAM provides to the `service_grant` and `on_behalf_of` backends; how a
mixed deployment chooses a backend.

Not in scope: the library interface itself (upstream spec), and the server-side
design of grants and exchange (ADR 0036).

## What exists today

- **Upstream spec** ([keystone-specs change 1011888]): a library, working name
  `oslo.delegation`, with a `DelegationManager` (`ensure`, `get`, `auth_for`,
  `delete`, `for_operation`), a `DelegationBackend` plugin interface, and three
  backends: `trust`, `service_grant`, `on_behalf_of`. Handles are opaque
  `<kind>:<id>` strings; an unprefixed handle is a legacy trust id, so stored
  data needs no migration. Backend selection is `auto` (probe once) or pinned.
- **Keystone** serves `OS-TRUST`.
- **IAM** serves service grants and on-behalf-of exchange
  ([ADR 0036](../../adr/0036-service-delegation.md)) and a partial `OS-TRUST`
  ([Python API compatibility](../../contributor/python-compatibility.md)).

## Proposed direction

### Library part

As in the upstream spec. The co-existence rules add two requirements:

- the library is the only interface services use for delegation, so that no
  service code depends on IAM (R2);
- the `trust` backend is a supported, long-lived backend for Keystone
  deployments, not a deprecated migration aid (R1, R8). The upstream spec plans
  to deprecate it "once no consumer remains"; that has to be read per
  deployment.

### Keystone part

None required. Keystone deployments use the existing trust API through the
`trust` backend.

### IAM part

- The `service_grant` and `on_behalf_of` endpoints of ADR 0036, stable enough to
  back a released library.
- The `keystoneauth1` plugins `v4servicegrant` and `v4onbehalfof`.
- A way for the `auto` probe to discover that grants and exchange are available
  (a discovery document or a version entry).
- `OS-TRUST` parity, so that the `trust` backend works against IAM in mixed and
  transition deployments.
- Turning trusts off in IAM deployments, once every service a deployment runs
  uses a grant backend (roadmap [phase 4](../roadmap.md#phase-4)).

### Service part

Each service replaces its trust create and delete calls with `ensure` and
`delete`, its trust-based authentication with `auth_for(handle)`, and its token
refresh with `for_operation`. Glance (operation) and Heat (standing) are the
pilots.

## Co-existence

| Topology      | Standing delegation | Operation delegation | Notes                                              |
| ------------- | ------------------- | -------------------- | -------------------------------------------------- |
| Keystone only | `trust`             | `trust`              | Unchanged behaviour, now behind the library        |
| IAM only      | `service_grant`     | `on_behalf_of`       | Trusts can be switched off                         |
| Mixed         | open question 1     | open question 1      | A grant is only redeemable at IAM (ADR 0036)       |

## Security considerations

- Trusts are not bounded on the server the way grants are (role ceiling,
  lifetime ceiling, audit). The upstream spec enforces the common subset in the
  library for the `trust` backend: impersonation, no redelegation, no use
  counter, a lifetime ceiling.
- Delegation facts come from the authentication chain, never from scope
  ([security model](../../contributor/security-model.md)). A token obtained
  through any backend must carry the chain so the resolver of
  [service-side authorization](service-authz.md) can bound it.
- Handles are not secrets, but they are not logged above debug level.

## Dependencies

- `keystoneauth1` plugins for the IAM backends.
- `oslo.context` and `keystonemiddleware` exposing the effective delegation of
  an inbound token (upstream spec).
- None on scope-less tokens: grants work with scoped tokens
  ([existing roadmap §2.1](../../roadmap.md#dependencies)).

## Open questions

1. **Mixed deployments.** When both identity services share a database, does
   `auto` prefer grants (and route the services that redeem them to IAM), or does
   the operator pin `trust` until the move to IAM is complete?
2. **Existing trusts in a move to IAM.** Are standing trusts converted to grants
   by a tool, re-created by `ensure` on the next operation, or left to expire?
3. **Per-resource delegates.** Magnum needs a per-cluster delegate, which the
   `service_grant` backend does not support today. Does IAM extend the grant
   model, or does Magnum stay on `trust` (upstream open question 5)?
4. **Redelegation.** Heat with `allow_trusts_redelegation` relies on it; grants
   do not offer it (upstream open question 4).
5. **Who maintains the IAM backends** in an upstream library?
6. **EC2 credentials created under a trust** need an answer before trusts can be
   switched off in IAM deployments.

## Work items

- Upstream: library skeleton and `trust` backend; Glance and Heat pilots.
- IAM: stabilise ADR 0036 endpoints; `keystoneauth1` plugins; discovery for
  `auto`; `OS-TRUST` parity.
- Library: `service_grant` and `on_behalf_of` backends; devstack job per backend
  against each identity service.
- Services: adoption one at a time.

## References

- [keystone-specs change 1011888]
- [ADR 0036](../../adr/0036-service-delegation.md)
- [Vision §4.5](../../vision.md#delegation-without-secrets)
- [Roadmap stream D](../../roadmap.md#stream-d)

[keystone-specs change 1011888]: https://review.opendev.org/c/openstack/keystone-specs/+/1011888
