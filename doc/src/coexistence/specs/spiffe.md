# SPIFFE for the control plane

| Field    | Value                                                                              |
| -------- | ---------------------------------------------------------------------------------- |
| Status   | Draft skeleton                                                                     |
| Roadmap  | [Track W](../roadmap.md#track-w), steps 1 and 2                                    |
| Class    | S-lib for the middleware transport, I for the IAM listener and mapping             |
| Rules    | R2, R4, R6                                                                         |
| Upstream | `keystonemiddleware` change [1005601] (WIP proof of concept)                       |
| Owners   | Keystone: TBD. IAM: TBD. `keystonemiddleware`: TBD. Deployment tooling: TBD         |

## Summary

Every control-plane process gets a SPIFFE identity from SPIRE. Services
authenticate to the identity service, and to each other, with their SVID at the
TLS layer instead of a service user password. The service-facing parts live in
`keystonemiddleware` and the deployment tools, so that a service adopts them
once. Whether a Keystone deployment can benefit, and how, is the main open
question of this spec.

## Problem

Every service holds a Keystone password for its service user, usually with the
`admin` role, and `keystonemiddleware` uses it to validate tokens
([vision §2.6](../../vision.md#secrets-everywhere)). `X-Service-Token` exists only
because the transport carries no service identity. Removing those secrets needs
an identity that is not a secret in a configuration file.

## Scope and non-goals

In scope:

- SPIRE for the control plane: deployment, registration entries, trust domain
  layout ([SPIRE plan] phases 1 and 2);
- the `keystonemiddleware` SPIFFE mTLS transport for token validation;
- mapping a service's SPIFFE ID to a principal in the identity service;
- the SPIFFE sender constraint for tokens held by SVID holders, which is a gate
  of [scope-less tokens](scopeless-tokens.md).

Not in scope:

- tenant workloads ([workload identities](workload-identity.md));
- database and message queue credentials;
- service-to-service mTLS between services other than the identity service, as
  a first step.

## What exists today

- **IAM** has an internal interface that terminates SPIFFE mTLS and maps the
  peer SVID to a principal through the mapping engine
  ([ADR 0020](../../adr/0020-mapping-engine.md),
  [SPIRE plan] phase 3), and uses SPIFFE mTLS for Raft peers.
- **`keystonemiddleware`** has a WIP change ([1005601]) adding a SPIFFE mTLS
  transport, piloted against IAM in the `devstack-full` job for Nova only.
- **devstack**: a SPIRE plugin exists in this repository
  (`tools/devstack-plugin-spire`).
- **Keystone** has X.509 tokenless authorization: Apache terminates client TLS
  and Keystone maps certificate attributes to a user through federation mapping
  ([Keystone docs](https://docs.openstack.org/keystone/latest/admin/configure_tokenless_x509.html)).
  It has no SPIFFE-specific support.

## Proposed direction

### Library part

- `keystonemiddleware`: the SPIFFE mTLS transport, opt-in per service, using the
  Workload API to fetch and rotate the SVID. Falls back to the password
  transport when not configured.
- `keystoneauth1`: an mTLS session that presents the SVID, for service clients
  that call the identity service outside the middleware.

### IAM part

- The internal SPIFFE listener (shipped) and mapping rulesets for service
  SPIFFE IDs.
- The sender-constraint binding of a token to a SPIFFE ID, verified where the
  SVID is the TLS peer ([vision §5.4](../../vision.md#threat-model)).

### Keystone part

Open question 1. Candidate options:

- **A. None.** Keystone deployments keep service passwords. The middleware
  transport is only used against IAM. This satisfies R2 only if no service has to
  change for it, which holds while the transport is optional.
- **B. Reuse tokenless X.509.** The web server in front of Keystone terminates
  SPIFFE mTLS and passes the SVID's URI SAN to Keystone, which maps it with the
  existing tokenless mapping. Needs a documented mapping for URI SANs and a way
  to trust the SPIRE bundle.
- **C. Native support.** Keystone adds SPIFFE peer identity as an authentication
  method.

### Deployment tooling

SPIRE server and agents, registration entries per service and per compute host,
and the internal endpoints on SPIFFE mTLS (devstack, kolla-ansible,
openstack-ansible, OpenStack-Helm).

## Co-existence

| Topology      | Behaviour                                                                           |
| ------------- | ----------------------------------------------------------------------------------- |
| Keystone only | Depends on open question 1; at least unchanged (passwords)                          |
| IAM only      | Services validate tokens over SPIFFE mTLS without passwords                         |
| Mixed         | The internal endpoint used by the middleware decides which side the service talks to |

## Security considerations

- mTLS identifies the service, never the user it serves. A policy that needs the
  user reads `credentials`, not `service_credentials`
  ([vision §4.2](../../vision.md#control-plane-mtls)). Mapping a service's SVID
  to a principal with `admin` would bring back the service-user-with-admin
  pattern under a new name.
- The SPIFFE ID is bound, not the certificate thumbprint, because SPIRE rotates
  certificates.
- Trust domain and bundle distribution are a new root of trust for the control
  plane.

## Dependencies

- SPIRE packaged and deployable by the deployment tools.
- Required by the SPIFFE sender constraint of
  [scope-less tokens](scopeless-tokens.md) and by the service grants of
  [delegation](delegation.md), which are redeemed with the service SVID.

## Open questions

1. What is Keystone's part: none, tokenless X.509 reuse, or native support?
2. Does the middleware transport become the default once released, or stay
   opt-in until Keystone supports it?
3. Service-to-service calls: forward the user's token over mTLS, or exchange it
   (on-behalf-of)? The answer can differ per service
   ([existing roadmap §11](../../roadmap.md#open-ordering)).
4. Trust domain layout: one per deployment or per region, and the SPIFFE ID
   path convention for services and hosts.
5. Who owns SPIRE integration in each deployment tool?

## Work items

- Finish and merge the `keystonemiddleware` transport.
- SPIRE in devstack and in at least one production deployment tool.
- Mapping rulesets for service SPIFFE IDs, documented for operators.
- Keystone part, once open question 1 is answered.

## References

- [SPIRE plan]
- [Vision §4.2](../../vision.md#control-plane-mtls)
- [Roadmap A0, A1](../../roadmap.md#a0-spire)
- [ADR 0020](../../adr/0020-mapping-engine.md)

[1005601]: https://review.opendev.org/c/openstack/keystonemiddleware/+/1005601
[SPIRE plan]:
  https://github.com/openstack-experimental/keystone/blob/main/doc/plans/spire-integration.md
