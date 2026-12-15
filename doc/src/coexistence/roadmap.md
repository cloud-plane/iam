# Identity service roadmap

**Status:** Draft for discussion between the Keystone and IAM teams

**Date:** 2026-12-15

This roadmap orders the work for the OpenStack `identity` service as a whole,
whichever implementation serves it. It applies the
[co-existence rules](index.md#ground-rules) to the target model of the
[vision](../vision.md). It does not replace the
[authentication and authorization roadmap](../roadmap.md), which orders the
same work by workstream (A to E) and assumes IAM as the reference
implementation. This document adds what that one leaves out: for every phase,
what Keystone, IAM, the shared libraries and the services each have to deliver,
so that IAM can implement the vision without asking any service to depend on
IAM alone.

No release cycle is assigned here. The indicative cycles of the existing
roadmap ([§2.2](../roadmap.md#release-cycles)) still describe the size of the
work. Where this ordering differs from it, the difference is listed in
[section 4](#differences).

## 1. Principles of the ordering {#principles}

- **Libraries first.** A service adopts only what a released library offers
  (R2). Every phase therefore lands its library part one cycle before services
  are asked to adopt it.
- **Both identity services, or a seam.** A phase that asks services to change is
  done only when it works against Keystone and against IAM, either because both
  implement it or because a library seam hides the difference.
- **Tokens before authorization.** Services adopt request-time authorization
  only after scope-less tokens exist in both (R7).
- **Delegation and workload identity do not wait for tokens.** They are behind
  their own seams and can run in parallel.
- **IAM-only work is never on the critical path of a service.** IAM-only
  features (R5) can ship at any time without a service-facing dependency.

## 2. Phases {#phases}

```mermaid
flowchart TB
    p0["Phase 0<br/>Co-existence baseline"]
    p1["Phase 1<br/>Library seams"]
    p2["Phase 2<br/>JWT/JWS tokens in both,<br/>scope-less capable"]
    p3["Phase 3<br/>Services resolve<br/>authorization per request"]
    p4["Phase 4<br/>Per-backend retirements"]
    td["Track D<br/>Pluggable delegation"]
    tw["Track W<br/>SPIFFE and workload identity"]
    ti["Track I<br/>IAM-only features"]
    p0 --> p1 --> p2 --> p3 --> p4
    p1 --> td
    p0 --> tw
    tw -->|"sender constraint<br/>for SVID holders"| p2
    td --> p4
    tw --> p4
    p0 --> ti
```

Phases 0 to 4 are the main line. Tracks D, W and I run alongside it.

### Phase 0. Co-existence baseline {#phase-0}

Mostly delivered, and ongoing for the life of both projects.

| Part      | Deliverable                                                                                                                                           |
| --------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| Keystone  | None beyond its normal development. Announces schema and v3 changes through specs (R3).                                                               |
| IAM       | v3 parity against the Keystone schema; Fernet and Keystone JWS issuance and validation from the shared key repositories; parity tracked in [Python API compatibility](../contributor/python-compatibility.md) |
| Libraries | None                                                                                                                                                  |
| Services  | None                                                                                                                                                  |
| Process   | The [working practices](index.md#working-practices) agreed; tempest identity runs against both                                                       |

**Exit:** a deployment can run Keystone only, IAM only, or both on one database
without a service noticing which one answers.

### Phase 1. Library seams {#phase-1}

The libraries gain the seams that later phases plug backends into. Nothing
changes for a service that does not opt in.

| Part      | Deliverable                                                                                                                                                                       |
| --------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Keystone  | None required                                                                                                                                                                     |
| IAM       | The IAM backends of the new seams; `keystoneauth1` plugins for the v4 flows the seams use                                                                                         |
| Libraries | `keystonemiddleware`: offline JWT validation framework with a per-issuer key source (roadmap B1). The delegation library with its `trust` backend ([spec](specs/delegation.md)). `keystonemiddleware`: optional SPIFFE mTLS transport (roadmap A1) |
| Services  | Pilots only: Glance and Heat on the delegation library with the `trust` backend                                                                                                   |

**Exit:** the libraries are released with both backends where both exist, and
each seam has a devstack job against each identity service.

### Phase 2. JWT/JWS tokens in both, scope-less capable {#phase-2}

The step the rest of the vision depends on (R6). Spec:
[scope-less JWT tokens](specs/scopeless-tokens.md).

| Part      | Deliverable                                                                                                                                                                                                 |
| --------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Keystone  | Issues a JWT access token to the shared OpenStack token profile, with and without scope; publishes its verification keys; supports the scope-less gate claims (restrictions, audience narrowing, sender constraint) |
| IAM       | Issues the same profile ([ADR 0049](../adr/0049-oauth2-jwt-as-keystone-token.md) without `ks_scope`); validates Keystone's JWT, JWS and Fernet tokens (R6); may additionally issue full OAuth2 tokens Keystone does not read |
| Libraries | `keystonemiddleware` validates the profile from either issuer offline; parses `OpenStack-Target`; `keystoneauth1` and `openstacksdk` can request scope-less tokens and send the target per request              |
| Services  | Accept JWTs through the middleware. No authorization change yet: scope-less tokens are only accepted by services that have finished phase 3                                                                 |

**Exit:** a scope-less token issued by either identity service is validated by
`keystonemiddleware` at any service, and IAM accepts every token Keystone issues.

### Phase 3. Services resolve authorization per request {#phase-3}

Only after phase 2 (R7). Spec:
[service-side authorization resolution](specs/service-authz.md).

| Part      | Deliverable                                                                                                                                                                         |
| --------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| Keystone  | Whatever the Keystone backend of the resolution seam needs: either existing v3 calls or a new resolution API (open question in the spec)                                            |
| IAM       | `/v4/authz/check` and the IAM backend of the seam; the delegation-aware resolver                                                                                                     |
| Libraries | `keystonemiddleware` and `oslo.policy`: role resolution on the requested target (Mode 1 of the existing roadmap) with one backend per identity service                              |
| Services  | Enforce resource-owner-wins, declare the compatibility mode, accept scope-less tokens one service at a time                                                                         |

Full delegation of decisions (Mode 2) and the operation vocabulary (roadmap C3
and C4) follow inside this phase for services that want them. Whether Mode 2
needs a Keystone backend at all is an open question of the spec.

**Exit:** every service a deployment runs accepts scope-less tokens, with either
identity service.

### Phase 4. Per-backend retirements {#phase-4}

Retirements are decided per deployment and per backend, not for OpenStack as a
whole (R1).

| Retirement                     | Keystone deployments                       | IAM deployments                                          |
| ------------------------------ | ------------------------------------------ | -------------------------------------------------------- |
| Fernet validate-only, then off | Keystone team decides                      | Configuration switch ([ADR 0049](../adr/0049-oauth2-jwt-as-keystone-token.md)) |
| Scoped tokens                  | Kept as long as Keystone keeps them        | Kept as a compatibility option                           |
| Trusts                         | Kept: the `trust` backend is the delegation | Off by default once track D is complete, then removable from IAM |
| Service passwords              | Kept unless track W reaches Keystone       | Removed where SPIFFE covers the service                  |

### Track D. Pluggable delegation {#track-d}

Starts in phase 1 and needs no token change. Spec:
[pluggable delegation](specs/delegation.md), upstream
[keystone-specs change 1011888].

1. The delegation library with its `trust` backend; Glance and Heat pilots.
2. IAM: the `service_grant` and `on_behalf_of` backends against
   [ADR 0036](../adr/0036-service-delegation.md).
3. Every trust-consuming service moves to the library (Heat, Mistral, Senlin,
   Aodh, Trove, Magnum's conductor, Glance). This is the long pole.
4. IAM deployments switch the library to grants; Keystone deployments stay on
   trusts.

### Track W. SPIFFE and workload identity {#track-w}

Starts at phase 0. IAM-led, with library parts where services are touched.
Specs: [SPIFFE for the control plane](specs/spiffe.md) and
[workload identities](specs/workload-identity.md).

1. SPIRE for the control plane: devstack plugin and deployment tooling (roadmap
   A0).
2. Control-plane services authenticate with SVIDs (roadmap A1): the
   `keystonemiddleware` transport is the library part; whether Keystone accepts
   it is an open question of the spec.
3. Tenant workload identity (roadmap A2): vendor-data attestation
   ([ADR 0032](../adr/0032-vendor-data-jwt.md)) and the
   [OpenStack node attestor](https://github.com/cloud-plane/spire-nodeattestor-openstack).
   IAM-only on the server side; Nova needs configuration only.
4. Guests created by Magnum and Heat stop carrying credentials. This needs
   service changes, so it follows R2.

Sender constraint for SVID holders is one of the gates of phase 2, which is the
only place where the main line waits for track W.

### Track I. IAM-only features {#track-i}

SCIM, the OAuth2 provider, passkeys, the data plane (roadmap stream E), the
global mesh and every other v4 feature. They follow IAM's own ADRs (R4, R5) and
have no service-facing dependency. A track I feature that turns out to need a
service change moves to the main line as class S.

## 3. Mapping to the existing roadmap {#mapping}

| Existing milestone                             | Here                                                         |
| ---------------------------------------------- | ------------------------------------------------------------ |
| A0 SPIRE for the control plane                 | Track W, step 1                                              |
| A1 secretless control plane                    | Phase 1 (library transport) and track W, step 2              |
| A2 tenant workload identity                    | Track W, steps 3 and 4                                       |
| B1 JWT validation in the libraries             | Phase 1                                                      |
| B2 JWT issued by default                       | Phase 2, per identity service                                |
| B3 Fernet validate-only, then off              | Phase 4, per backend                                         |
| C1 per-request target and check API            | Server part may start in phase 1; service adoption in phase 3 |
| C2 scope-less JWT                              | Phase 2 (tokens) and phase 3 (acceptance by services)        |
| C3, C4 vocabulary and policy engine            | Phase 3                                                      |
| D1 to D3 delegation                            | Track D; D3 applies to IAM deployments only                   |
| E1 to E3 data plane                            | Track I                                                      |

## 4. Where this differs from the existing roadmap {#differences}

- **Authorization follows tokens.** The existing roadmap lets services adopt the
  check API (C1) with scoped tokens before scope-less tokens (C2). R7 puts
  service adoption after scope-less tokens exist in both. The server side of C1
  can still be built early.
- **Keystone is a target, not a stopping point.** The existing roadmap assumes a
  Keystone deployment cannot redeem grants or serve the check API "until Python
  Keystone gains them or is retired". Here every service-facing phase has a
  Keystone answer: a Keystone implementation or a Keystone backend of a library
  seam.
- **Trusts are not removed from OpenStack.** D3 becomes an IAM deployment
  decision. Keystone deployments keep trusts behind the delegation library.
- **Services migrate to a library, not to grants.** D2 becomes a migration to
  the delegation library; switching to grants is a configuration change for IAM
  deployments.

## 5. Open questions {#open-questions}

1. Does phase 2 need Keystone to support every scope-less gate (restrictions,
   audience narrowing, sender constraint), or may Keystone issue scope-less
   tokens only with a subset, with the services told which issuer offers what?
2. Can the server side of the check API ship in IAM before phase 2, so that its
   request schema is proven before services adopt it?
3. Which phase does a deployment that runs both identity services on one
   database follow when the two are at different phases?
4. Who drives the per-service migrations of track D, given that the long pole is
   in the service teams?
5. Is phase 4 documented here at all, or left entirely to each project?

[keystone-specs change 1011888]: https://review.opendev.org/c/openstack/keystone-specs/+/1011888
