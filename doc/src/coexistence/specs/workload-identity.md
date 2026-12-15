# Workload identities

| Field    | Value                                                                                   |
| -------- | --------------------------------------------------------------------------------------- |
| Status   | Draft skeleton                                                                          |
| Roadmap  | [Track W](../roadmap.md#track-w), steps 3 and 4                                         |
| Class    | I for attestation and mapping; S-lib where services consume workload tokens            |
| Rules    | R2, R4, R5                                                                              |
| Upstream | Not proposed yet                                                                        |
| Owners   | IAM: TBD. Node attestor: TBD. `keystonemiddleware`: TBD. Nova, Magnum, Heat: TBD        |

## Summary

Workloads get an identity without a stored secret: tenant VMs through SPIRE
attestation based on Nova vendor data, and off-cloud workloads (CI systems,
Kubernetes clusters) through federation of the JWT their platform issues. The
attestation and mapping are IAM features. Services are only touched where they
consume a workload's token directly or stop placing credentials into guests, and
those parts follow R2.

## Problem

Workloads that call OpenStack APIs hold long-lived secrets today: application
credentials, EC2 keys, and in Magnum and Heat guests a trustee password or a
per-server EC2 keypair written into the guest
([vision §2.6](../../vision.md#secrets-everywhere)). A secret in a guest is
readable by anyone who controls the guest.

## Scope and non-goals

In scope:

- tenant VM identity: attestation, the node attestor, the SVID layout, the
  mapping of an SVID to a project-bound principal;
- off-cloud workload federation (JWT from a trusted platform);
- how a workload's token reaches a service;
- replacing credentials in Magnum and Heat guests.

Not in scope: control-plane service identity ([SPIFFE](spiffe.md)).

## What exists today

- **IAM**: workload federation with platform JWTs
  ([ADR 0008](../../adr/0008-federation-workload.md)), Kubernetes TokenReview
  authentication ([ADR 0015](../../adr/0015-kubernetes-auth.md)), the mapping
  engine ([ADR 0020](../../adr/0020-mapping-engine.md)) and vendor-data
  attestation JWTs for Nova ([ADR 0032](../../adr/0032-vendor-data-jwt.md)).
- **Node attestor**: a SPIRE node attestor plugin pair for OpenStack VMs,
  verifying the IAM attestation JWT
  ([spire-nodeattestor-openstack](https://github.com/cloud-plane/spire-nodeattestor-openstack)).
- **Nova** supports dynamic vendor data from an external URL; no code change is
  needed to call IAM.
- **Keystone** supports OIDC and SAML federation for users through the web
  server. It has no JWT bearer exchange for workloads and no attestation.

## Proposed direction

### IAM part

- Vendor-data attestation (shipped) and its placement check against Nova.
- Mapping rules from `spiffe.project_id` and from platform JWT claims to a
  project-bound workload principal. Narrow authority by default, wider authority
  only by explicit rules ([vision §6.4](../../vision.md#workload-bindings)).
- Token endpoint support for JWT-SVID client authentication
  (`private_key_jwt`).

### Node attestor

Released and maintained somewhere with review, CI and release practice. Its home
is open question 1.

### Library part

Only if workloads present a JWT-SVID directly to service APIs (open question 2):
`keystonemiddleware` validates the SPIRE trust domain's JWT-SVIDs and resolves
the mapped principal. If workloads exchange the SVID for an identity-service
token first, no library change is needed.

### Keystone part

None required. Tenant workload identity is an IAM feature (R5), and Nova's
vendor-data configuration is the only service touch point. Keystone deployments
keep application credentials and EC2 keys.

### Service part

- **Nova**: configuration of the vendor-data URL and a per-host SVID.
- **Magnum, Heat**: stop writing a trustee password or EC2 keypair into guests;
  guest components authenticate as the workload principal. This is a service
  code change, so it has to keep working with Keystone (open question 3).

## Co-existence

| Topology      | Behaviour                                                                                          |
| ------------- | -------------------------------------------------------------------------------------------------- |
| Keystone only | No workload identity; application credentials, EC2 keys and trusts in guests as today              |
| IAM only      | VMs attested through vendor data; workloads authenticate with SVIDs; guests hold no credentials    |
| Mixed         | Vendor data and workload authentication are routed to IAM; tokens issued to workloads stay at IAM-routed paths unless Keystone can validate them |

## Security considerations

- Authority comes from what Nova attests on the server side. Metadata that the
  guest or the user supplies never decides roles.
- A workload acts as itself, not as the user who created it. Resources it creates
  are owned by the workload principal. This is a deliberate narrowing compared
  with an impersonating trust.
- Attestation JWTs are single use (`jti`) and short-lived.
- Federation mapping rules are a grant: writing them is a privileged operation
  and is audited.

## Dependencies

- [SPIFFE for the control plane](spiffe.md): SPIRE deployment and per-host
  compute SVIDs.
- [Pluggable delegation](delegation.md) for the conductor side of Magnum; the
  guest side migrates independently ([vision §4.5](../../vision.md#delegation-without-secrets)).

## Open questions

1. **Node attestor home.** It is a Go plugin outside OpenStack governance and
   release practice. Where is it reviewed, tested and released?
2. **Token path to services.** Do workloads present JWT-SVIDs directly to
   service APIs (a `keystonemiddleware` change, so R2 applies), or exchange them
   at IAM for an identity-service token (no library change)?
3. **Magnum and Heat guests.** Their guest-side changes are service changes. Is
   the old path (trust or EC2 keypair in the guest) kept as the Keystone
   backend, so that both identity services keep working?
4. **Off-cloud federation for Keystone.** Is platform JWT federation an IAM-only
   feature, or is it worth a Keystone implementation?
5. **Retirement of application credentials and EC2 keys** for on-cloud
   automation, once SVIDs cover it: is this a per-deployment choice only
   ([vision open question 6](../../vision.md#open-questions))?

## Work items

- Node attestor: decide its home, release it.
- IAM: harden attestation and mapping for production; operator guide.
- Devstack: end-to-end job from VM boot to an API call with the workload's
  identity.
- Magnum and Heat: guest-side designs with their teams.

## References

- [Vision §4.6, §6.4](../../vision.md#tenant-workload-identity)
- [Roadmap A2](../../roadmap.md#a2-workload-identity)
- [ADR 0008](../../adr/0008-federation-workload.md),
  [ADR 0015](../../adr/0015-kubernetes-auth.md),
  [ADR 0020](../../adr/0020-mapping-engine.md),
  [ADR 0032](../../adr/0032-vendor-data-jwt.md)
- [SPIRE plan](https://github.com/openstack-experimental/keystone/blob/main/doc/plans/spire-integration.md)
