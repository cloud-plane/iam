# Service-side authorization resolution

| Field    | Value                                                                       |
| -------- | --------------------------------------------------------------------------- |
| Status   | Draft skeleton                                                              |
| Roadmap  | [Phase 3](../roadmap.md#phase-3)                                            |
| Class    | S-lib ([classification](../index.md#classifying)), possibly S-both          |
| Rules    | R2, R7                                                                      |
| Upstream | Not proposed yet                                                            |
| Owners   | Keystone: TBD. IAM: TBD. `keystonemiddleware`, `oslo.policy`: TBD           |

## Summary

Services stop reading the authorization scope from the token. For each request
they resolve the effective roles (and later permissions) of the subject on the
requested target through a library seam in `keystonemiddleware` and
`oslo.policy`. The seam has one backend per identity service, so a service
adopts the change once and it works with Keystone and with IAM. Services start
only after [scope-less tokens](scopeless-tokens.md) exist in both (R7).

## Problem

With scope-less tokens the token no longer says on which project the caller
acts, and it no longer carries roles. Something has to answer "which roles does
this subject have on this target, given how it authenticated" for every request.
The vision answers with a check API served by IAM
([vision §4.4, §6.3](../../vision.md#authz-api)). Under R2 a service cannot
depend on an IAM-only API, so the answer must also exist for Keystone
deployments.

## Scope and non-goals

In scope:

- the request contract services follow (`OpenStack-Target`, resource-owner-wins);
- role resolution on the requested target (Mode 1 of the
  [existing roadmap](../../roadmap.md#check-api-modes));
- the seam in the libraries and its two backends;
- the per-service compatibility-mode declaration.

Later, inside the same phase, and only for services that want it:

- full decisions (Mode 2), the operation vocabulary and permission sets
  (roadmap C3 and C4).

Not in scope:

- the token format ([scope-less JWT tokens](scopeless-tokens.md));
- the IAM data plane, which is an IAM deployment choice
  ([IAM data plane](../../iam-data-plane.md)).

## What exists today

- **Keystone** resolves roles on a scope at token validation and returns them in
  the validation response. It can list effective role assignments of a user on a
  project (`GET /v3/role_assignments?effective&user.id=...&scope.project.id=...`).
  It has no API that takes a subject, a chain and a target and returns roles.
- **IAM**: the check API `/v4/authz/check` is designed in the
  [vision](../../vision.md#authz-api) and the
  [data plane design](../../iam-data-plane.md); its request schema is not frozen
  ([vision open question 10](../../vision.md#open-questions)).
- **`oslo.policy`** evaluates rules locally on the credentials that
  `keystonemiddleware` put in the request context. It has an `http` check that
  can call an external service.
- The request contract (`OpenStack-Target`, resource-owner-wins, compatibility
  mode) is described in [vision §5](../../vision.md#scopeless-tokens).

## Proposed direction

### Library part

- `keystonemiddleware` parses `OpenStack-Target`, rejects a target that
  conflicts with a scoped token, and passes the requested target to the service
  as a client assertion, not as an attested scope.
- A resolution seam (in `keystonemiddleware`, `oslo.policy` or both, open
  question 1) with a `resolve(subject, chain, target)` call that returns the
  effective roles, with one backend per identity service.
- A request-scoped memo, no cross-request decision cache by default, a list of
  replicas with a fail-closed breaker, and the state `version` logged with every
  decision, as the existing roadmap asks for the `oslo.policy` check type.

### Keystone part

One of the following, open question 2:

- **A. No server change.** The Keystone backend computes roles from existing v3
  calls. Cheap to start, but several calls per request, and the delegation
  bounds of trusts and application credentials have to be applied in the library.
- **B. A resolution API in Keystone.** Keystone gains an endpoint that answers
  the same question as the IAM check API (R2, second option). One call per
  request, and the delegation bounds stay on the server.

### IAM part

- `/v4/authz/check` with a frozen request schema, and the IAM backend of the
  seam.
- The delegation-aware resolver: for a delegated chain the roles are the live
  roles of the subject on the target, intersected with the delegated roles, and
  the target must equal the delegated project
  ([ADR 0036 §7](../../adr/0036-service-delegation.md)).

### Service part

- Enforce resource-owner-wins on every resource operation before accepting a
  per-request target.
- Make the one-time compatibility-mode declaration that their policy rules
  compare the target with each resource's owner.
- Accept scope-less tokens, one service at a time, with an off switch.

## Co-existence

| Topology      | Behaviour                                                                          |
| ------------- | ---------------------------------------------------------------------------------- |
| Keystone only | Keystone backend of the seam (option A or B)                                       |
| IAM only      | IAM backend, `/v4/authz/check`, optionally served by the data plane               |
| Mixed         | One backend per service configuration; which one is open question 5              |

## Security considerations

- Security decisions are keyed on the authentication chain, never on the
  requested target ([security model](../../contributor/security-model.md)).
- A delegated caller's target must equal the delegated project. A resolver that
  ignores the delegation lets the target widen it. This holds for both backends,
  which is why option A has to reproduce it in the library.
- No allow is served from a cache across requests unless the operator opts in
  ([vision open question 9](../../vision.md#open-questions)).
- The service never treats the requested target as attested. The
  compatibility-mode declaration exists for this reason.

## Dependencies

- [Scope-less JWT tokens](scopeless-tokens.md) in both identity services (R7).
- The [delegation seam](delegation.md), so that the resolver knows the chain
  kinds it must bound.

## Open questions

1. Does the seam live in `keystonemiddleware` (roles put in the context before
   `oslo.policy` runs) or in `oslo.policy` (a check type), or both?
2. Keystone part: option A (library over v3) or option B (a Keystone API)? Is
   option A acceptable for performance and for delegation bounds?
3. Does the check API receive the credential or a signed chain assertion
   ([vision open question 10](../../vision.md#open-questions))? The answer has to
   fit both backends.
4. Does Mode 2 (full decisions with an operation vocabulary) need a Keystone
   backend, or may it be IAM-only as long as a service that uses Mode 1 keeps
   working with Keystone?
5. In a mixed deployment, may a service resolve through IAM while tokens are
   issued by Keystone?
6. Can the IAM server part ship before phase 2, so that the request schema is
   proven before services adopt it?

## Work items

- Freeze the check API request schema.
- Library seam and the Keystone backend (option A or B).
- IAM backend and delegation-aware resolver.
- Per-service adoption: resource-owner-wins, compatibility-mode declaration,
  devstack job per backend.

## References

- [Vision §4.4, §5, §6](../../vision.md#authz-policy-asks-keystone)
- [Roadmap stream C and §5.1](../../roadmap.md#stream-c)
- [IAM data plane and check API](../../iam-data-plane.md)
- [ADR 0036](../../adr/0036-service-delegation.md)
