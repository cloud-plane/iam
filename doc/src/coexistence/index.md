# Keystone and IAM: co-existence and parallel development

**Status:** Draft for discussion between the Keystone and IAM teams

**Date:** 2026-12-15

**Audience:** the Keystone core team, IAM contributors, maintainers of the
shared client and middleware libraries (`keystonemiddleware`, `keystoneauth1`,
`oslo.policy`, `openstacksdk`) and the service teams that consume them.

This document states how Python Keystone and IAM are developed in parallel and
how they co-exist in one OpenStack ecosystem. The rules in
[section 2](#ground-rules) are the agreed basis. The working practices in
[section 4](#working-practices) onward are proposals that the two teams still
have to confirm. What each team builds, and in which order, is in the
[identity service roadmap](roadmap.md). The dedicated specs for the vision steps
are listed in the [spec index](specs/index.md).

## 1. Terms {#terms}

| Term               | Meaning in this document                                                                                                                                                                        |
| ------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Keystone           | Python Keystone (`openstack/keystone`), the identity service of OpenStack today                                                                                                                 |
| IAM                | This project, the Rust identity service (also called keystone-rs or Rust Keystone elsewhere in this book)                                                                                       |
| identity service   | The `identity` service type in the OpenStack catalog, whichever of the two implements it                                                                                                        |
| shared libraries   | `keystonemiddleware`, `keystoneauth1`, `oslo.policy`, `oslo.context`, `openstacksdk` and any new library (such as the delegation library) that services use to talk to the identity service |
| service-facing     | A change that needs another OpenStack service, a client or a library to change its code or configuration                                                                                       |
| shared data model  | The database tables owned by Keystone, and the v3 API schema                                                                                                                                    |

> **Note on naming.** Most of this book says "Keystone" for this
> implementation. In this section, the roadmap and the specs, "Keystone" always
> means the Python implementation. Aligning the terms across the book is
> [open question 1](#open-questions).

## 2. Ground rules {#ground-rules}

These rules come from the direction set for the project. They hold for every
feature, spec and ADR.

- **R1. IAM is an alternative, not a replacement.** IAM is an alternative
  identity service with its own feature set. Nothing in its roadmap requires a
  deployment to remove Keystone, and nothing in it deprecates Keystone.
- **R2. Service-facing changes work with either identity service.** A new
  authentication or authorization feature, or a change to an existing one,
  that requires other OpenStack services to adapt must either
  - be implemented as additional middleware or library code
    (`keystonemiddleware`, `keystoneauth1`, `oslo.policy` and similar), so that
    a service adopts it once and it works against either identity service, or
  - also be available in Keystone.

  A service team is never asked to adopt something that only works with IAM.
- **R3. Keystone owns the shared data model.** The current database model and
  the v3 API schema belong to Keystone. Every change there is synchronized into
  IAM, so that IAM stays compatible.
- **R4. IAM owns its own extensions.** IAM-specific database tables, Raft
  keyspaces and the v4 API belong to IAM. They are not aligned with Keystone.
- **R5. IAM-only features stay IAM-only.** Functionality that is specific to
  IAM (for example SCIM provisioning) does not need to be supported by Keystone.
- **R6. Tokens move to JWT/JWS in both, and IAM accepts Keystone's.** The
  general vision is to move OpenStack to scope-less tokens, which requires a
  switch to JWT/JWS. Both Keystone and IAM need to support it. IAM must accept
  tokens issued by Keystone. The opposite is not strictly necessary: IAM may
  issue full OAuth2 tokens that Keystone does not validate.
- **R7. Authorization adoption follows tokens.** Services start adopting
  request-time resolution of authorization decisions only once scope-less
  tokens are available from both Keystone and IAM.
- **R8. Delegation is a pluggable abstraction.** Trusts are replaced by a new
  pluggable delegation abstraction for OpenStack services. Keystone deployments
  use a `trust` plugin, IAM deployments use service grants
  ([keystone-specs change 1011888]).

R2 and R8 are the same idea applied twice: when the two identity services
differ, the difference is hidden behind a seam in a shared library, and the
service code is written once against the seam.

## 3. Classifying a change {#classifying}

> **Status:** proposed.

Before a design starts, it is classified. The class decides who owns it, where
the spec lives and which side has to implement what.

```mermaid
flowchart TB
    start["New feature or change"] --> q1{"Do other services,<br/>clients or libraries<br/>have to adapt?"}
    q1 -->|yes| s["Class S: service-facing (R2)"]
    q1 -->|no| q2{"Does it change a<br/>Keystone table or<br/>the v3 API?"}
    q2 -->|yes| k["Class K: shared data model (R3)"]
    q2 -->|no| i["Class I: IAM-only (R4, R5)"]
    s --> s1{"Can a library seam<br/>hide the difference?"}
    s1 -->|yes| slib["S-lib: library with one backend<br/>per identity service"]
    s1 -->|no| sboth["S-both: implemented in<br/>Keystone and in IAM"]
```

| Class  | Example                                                                  | Who designs                        | Where the spec lives                                          | Who implements                                                     |
| ------ | ------------------------------------------------------------------------ | ---------------------------------- | ------------------------------------------------------------- | ------------------------------------------------------------------ |
| S-lib  | Delegation library with `trust` and `service_grant` backends             | Both teams with the library owners | `openstack/keystone-specs` (or the owning library's specs)    | Library owners; each backend by the team of its identity service   |
| S-both | Scope-less JWT access tokens that every service validates                | Both teams                         | `openstack/keystone-specs`, mirrored by an IAM ADR if needed  | Keystone and IAM, each in its own code base, to one shared contract |
| K      | A new column on a Keystone table, a new v3 attribute                     | Keystone team                      | `openstack/keystone-specs`                                     | Keystone first, IAM follows (R3)                                   |
| I      | SCIM, v4 resources, Raft storage, OAuth2 provider internals             | IAM team                           | An ADR in this repository                                      | IAM only                                                           |

A change can have parts in more than one class. The vision-step specs in this
book split themselves along these lines: each states its Keystone part, its IAM
part and its library part.

## 4. Working practices {#working-practices}

> **Status:** proposed. Each item needs agreement from both teams.

### 4.1 Specs and decisions

- Class S and class K designs are written as specs for
  `openstack/keystone-specs`, because they bind Keystone, the libraries or the
  services. The drafts in [specs](specs/index.md) are staging copies, to be
  proposed upstream once they have enough substance.
- Class I designs are ADRs in this repository. An ADR may implement the IAM part
  of an upstream spec. It cites the spec, and it may not change the shared
  contract the spec defines.
- An IAM ADR that turns out to need something from a service or a library is
  re-classified as class S before it is accepted.

### 4.2 Keeping the shared data model in sync (R3)

- IAM never adds, drops or alters a Keystone-owned table or column. New state
  goes into IAM-owned tables or keyspaces (R4).
- Every Keystone release is checked for schema migrations and v3 API changes.
  Each one gets an IAM tracking item, and the outcome is recorded in
  [Python API compatibility](../contributor/python-compatibility.md).
- IAM states which Keystone schema versions it supports when it shares a
  database with Keystone.
- The tempest identity suite runs against both services. A v3 behaviour that IAM
  deliberately does not follow (for example [pagination](../adr/0029-pagination.md))
  is documented as a deviation, not left as a failure.

### 4.3 Library seams (R2, R8)

When a shared library gains a seam with one backend per identity service:

- The backend is chosen by configuration. An `auto` mode may probe the identity
  service once, but a backend pinned by the operator that is not available fails
  at service start-up, never at the first request.
- Every backend honours the same semantic contract. Where one backend is weaker
  (for example trusts, which the server does not bound), the library enforces
  the common subset itself, as the delegation spec does.
- Both backends are tested in the library's own CI: a devstack job per identity
  service.
- The team of each identity service maintains its backend. Library owners keep
  the interface.

### 4.4 Tokens (R6)

- Token formats that Keystone issues (Fernet, JWS, and the JWT access token it
  adds for scope-less tokens) are validated by IAM in every release.
- Formats that only IAM issues are marked as such. Where a mixed deployment
  could route an IAM-issued token to Keystone, the deployment guide says how the
  routing avoids it.

### 4.5 Communication and cadence

- A recurring joint slot (an IRC meeting agenda item and a PTG session) reviews
  class S and class K work in progress.
- Shared libraries follow the OpenStack release cycle. IAM releases on its own
  schedule, but every IAM release states the OpenStack releases it was tested
  with.

## 5. Ownership {#ownership}

| Area                                               | Owner                       | The other side                                                                 |
| -------------------------------------------------- | --------------------------- | ------------------------------------------------------------------------------ |
| Keystone database tables and migrations            | Keystone                    | IAM reads and writes them for compatibility, never changes their schema (R3)  |
| v3 API schema                                      | Keystone                    | IAM implements it and tracks parity (R3)                                       |
| IAM tables, Raft keyspaces                         | IAM                         | Keystone has no view of them (R4)                                              |
| v4 API                                             | IAM                         | Not implemented by Keystone (R4)                                               |
| Fernet and Keystone JWS token formats              | Keystone                    | IAM validates and may issue them (R6)                                          |
| Keystone JWT access token (scope-less capable)     | Keystone, to a shared profile | IAM validates it (R6)                                                        |
| IAM OAuth2 JWT ([ADR 0049](../adr/0049-oauth2-jwt-as-keystone-token.md)) | IAM | Keystone is not required to validate it (R6)                          |
| Shared libraries, their interfaces                 | Library owners              | Each identity service team owns its backend (R2)                               |
| Policy rules of the identity service itself        | Each service its own        | Keystone uses `oslo.policy`, IAM uses Rego; not aligned                        |

## 6. Deployment topologies {#topologies}

| Topology                    | What it gets                                                                                                                                                                           |
| --------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Keystone only               | Every service-facing feature, through the Keystone backend of each library seam (R2). No IAM-only features.                                                                            |
| IAM only                    | Every service-facing feature, through the IAM backend. All IAM-only features. Keystone tables are still present, because IAM serves v3 from them.                                       |
| Mixed, one shared database  | Both services behind one endpoint, routed by path (see [compatibility](../getting-started/compatibility.md)). v3 is served by either. v4 and IAM-only features are routed to IAM. Tokens IAM issues in an IAM-only format must not reach Keystone. |

## 7. What this changes in existing documents {#reconciliation}

Several documents in this book were written with Keystone's retirement as an
end state. They are not changed by this draft. The items below are listed so
that each can be amended in its own change once the rules are agreed.

| Document                                                                 | Statement                                                                                           | Rule  | Proposed change                                                                                              |
| ------------------------------------------------------------------------ | --------------------------------------------------------------------------------------------------- | ----- | ------------------------------------------------------------------------------------------------------------ |
| [Vision §9](../vision.md#adoption)                                       | Python Keystone keeps validating the tokens Rust Keystone issues until it is retired                | R1, R6 | Keystone validating IAM tokens is optional; drop "until it is retired"                                       |
| [Roadmap §2.2](../roadmap.md#schedule-shapes)                            | Dates assume Rust Keystone as the reference implementation; Python Keystone gains features or is retired | R1, R2 | Service-facing milestones need a Keystone backend or a Keystone implementation, not a retirement             |
| [Roadmap §2](../roadmap.md#workstreams)                                  | C1 (check API adoption by services) runs before C2 (scope-less JWT)                                  | R7    | Service adoption of authorization resolution starts after scope-less tokens exist in both; C1 server work may still start early |
| [Roadmap D3](../roadmap.md#d3)                                           | Trusts off, then removed                                                                            | R8    | Applies to IAM deployments; Keystone deployments keep the `trust` backend                                    |
| [ADR 0026 §13](../adr/0026-oauth2-oidc-provider.md)                      | Stage 4: Python Keystone retirement                                                                 | R1    | Re-word as "a deployment may move v3 issuance to IAM", not a project-wide stage                              |
| [ADR 0036](../adr/0036-service-delegation.md)                            | Services migrate from trusts to grants directly                                                     | R8    | Services migrate to the delegation library; grants are its IAM backend                                       |
| [Compatibility](../getting-started/compatibility.md)                     | "Keystone-NG augments Python Keystone"                                                              | R1    | Naming only, see open question 1                                                                             |

## 8. Open questions {#open-questions}

1. **Naming.** Is the project called IAM everywhere, including in this book,
   the binaries and the crates, or does "keystone-rs" stay as the technical name?
   The book currently uses "Keystone" for this implementation.
2. **What "also available in Keystone" means (R2).** Is a library seam whose
   Keystone backend is built from existing v3 calls enough, or must Keystone
   expose the same server-side API? The answer differs per feature and is asked
   again in each spec.
3. **Who maintains the IAM backend of a shared library?** The IAM team, the
   Keystone team, or the library owners? Upstream libraries need core reviewers
   who accept the code.
4. **Governance status of IAM.** Is IAM an OpenStack deliverable, an
   OpenStack-hosted project outside the governance, or an external project?
   This decides whether its specs can live in `openstack/keystone-specs` and who
   may approve them.
5. **Schema compatibility window.** Which Keystone releases must IAM support
   when it shares a database with Keystone: the current one only, or N and N-1
   for rolling upgrades?
6. **Mixed deployments and IAM-only tokens.** R6 lets IAM issue tokens Keystone
   cannot validate. In a mixed deployment, is it enough to route by path, or
   does Keystone need to at least reject such tokens with a clear error?
7. **Keystone-only deployments and IAM-only features.** Is an IAM-only feature
   allowed to show up in a shared library as an optional capability (for example
   a `keystoneauth1` plugin that only works against IAM), as long as no service
   has to use it?
8. **Spec home for drafts.** Do the vision-step specs stay here until they are
   ready, or do they move to `openstack/keystone-specs` from the start?

[keystone-specs change 1011888]: https://review.opendev.org/c/openstack/keystone-specs/+/1011888
