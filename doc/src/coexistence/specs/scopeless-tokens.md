# Scope-less JWT tokens

| Field    | Value                                                                    |
| -------- | ------------------------------------------------------------------------ |
| Status   | Draft skeleton                                                           |
| Roadmap  | [Phase 2](../roadmap.md#phase-2)                                         |
| Class    | S-both ([classification](../index.md#classifying))                       |
| Rules    | R2, R6, R7                                                               |
| Upstream | Not proposed yet                                                         |
| Owners   | Keystone: TBD. IAM: TBD. `keystonemiddleware`, `keystoneauth1`: TBD      |

## Summary

Keystone and IAM both issue a signed JWT access token that can be scope-less:
it names the subject and the authentication chain, and the caller names the
target on each request. Both follow one shared token profile, so that
`keystonemiddleware` validates either issuer the same way. IAM also validates
every token Keystone issues. Services do not yet act on scope-less tokens in
this step; that is [service-side authorization resolution](service-authz.md).

## Problem

Today a token carries its scope ([vision §2.1](../../vision.md#tokens-carry-scope)).
A user with roles on many projects holds one token per project, and every token
is checked online at Keystone. The vision replaces this with a token that says
who and a request that says where
([vision §4.3](../../vision.md#public-api-jwt)). That only works across
OpenStack if both identity services can issue such a token and every service can
validate it, which R2 and R6 require.

## Scope and non-goals

In scope:

- the shared token profile (claims, header, signing algorithms, key discovery);
- issuance by Keystone and by IAM, with and without scope;
- validation of the profile in `keystonemiddleware`;
- IAM's acceptance of Keystone-issued tokens (Fernet, JWS and the new JWT);
- the three gates on scope-less tokens
  ([vision §5.4](../../vision.md#threat-model)).

Not in scope:

- how a service turns a scope-less token and a target into a decision
  ([service-side authorization](service-authz.md));
- IAM-only OAuth2 tokens that Keystone does not read (R6 allows them);
- the retirement of Fernet (roadmap [phase 4](../roadmap.md#phase-4)).

## What exists today

- **Keystone** issues Fernet tokens and, since Stein, JWS tokens (`[token]
  provider = jws`, ES256, public keys distributed through a key repository on
  the filesystem). Both are reference tokens: the scope is in the token, the
  roles are resolved at validation. An unscoped token exists, but it carries no
  authorization and services reject it; it is not a scope-less token.
- **IAM** issues and validates Fernet and Python-compatible JWS tokens
  ([ADR 0026 §10, phase 0](../../adr/0026-oauth2-oidc-provider.md)), and the
  OAuth2 JWT as a third v3 token format with an optional `ks_scope`
  ([ADR 0049](../../adr/0049-oauth2-jwt-as-keystone-token.md)). The scope-less
  token of the vision is that format without `ks_scope`.
- **IAM** already has DPoP for OAuth2 tokens
  ([ADR 0043](../../adr/0043-oauth2-dpop.md)), service-type audiences
  ([ADR 0036 §7.1](../../adr/0036-service-delegation.md)) and token
  restrictions in its data model.
- **`keystonemiddleware`** validates tokens online against the identity service.
  Offline JWT validation is milestone B1 of the
  [existing roadmap](../../roadmap.md#stream-b) and phase 1 of the
  [identity roadmap](../roadmap.md#phase-1).

## Proposed direction

### Shared token profile

A single profile, documented in the upstream spec, that both identity services
issue and the middleware validates. Candidate content, to be confirmed:

- JOSE header: `typ: at+jwt`, `alg` from an allowlist, `kid`.
- Claims from RFC 9068: `iss`, `sub`, `aud`, `exp`, `iat`, `jti`, plus
  OpenStack claims for the authentication methods, the audit ids, the
  authentication chain, an optional scope, `restrictions` and `cnf`.
- Key discovery: JWKS published by each issuer, with a fallback to a
  filesystem key repository for Keystone.

[ADR 0049 §3](../../adr/0049-oauth2-jwt-as-keystone-token.md) is IAM's current
claim set and a starting point, not the profile.

### Keystone part

- A new token format (or an extension of the JWS provider) that emits the
  profile, with scope optional.
- Publishing of the verification keys in a form the middleware and IAM can
  fetch.
- The gate claims: `restrictions`, audience narrowing on request, and a sender
  constraint (see open questions for how much of this Keystone carries).

### IAM part

- Issue the profile (ADR 0049 format, adjusted to the profile if it differs).
- Validate the Keystone JWT: trust Keystone as an issuer, fetch its keys, map
  its claims into the same `TokenPayload` as an IAM token, and resolve roles
  live as for every other format.
- Keep validating Keystone Fernet and JWS tokens (already shipped).
- Optionally issue full OAuth2 tokens beyond the profile. These are marked
  IAM-only.

### Library part

- `keystonemiddleware`: offline validation of the profile, a configured list of
  trusted issuers with their key sources, audience check against the service
  type, `cnf` verification (DPoP proof or SPIFFE peer), and an environment for
  the service that is identical whichever issuer signed the token.
- `keystoneauth1`, `openstacksdk`: request a scope-less token, request an
  audience, add DPoP proofs, send `OpenStack-Target` per request.

### Service part

None in this step. A service that has not done
[authorization resolution](service-authz.md) keeps receiving scoped tokens.
The middleware rejects a scope-less token at a service that has not opted in.

## Co-existence

| Topology      | Behaviour                                                                                                                                    |
| ------------- | -------------------------------------------------------------------------------------------------------------------------------------------- |
| Keystone only | Keystone issues the profile; the middleware validates it offline; Fernet and JWS keep working                                                |
| IAM only      | IAM issues the profile and its own OAuth2 tokens; the middleware validates the profile                                                       |
| Mixed         | Both issue the profile. IAM validates Keystone's tokens (R6). Keystone does not have to validate IAM's (R6), so IAM-only tokens must not be routed to Keystone |

## Security considerations

- A scope-less bearer token is the subject's full authority. The three gates of
  [vision §5.4](../../vision.md#threat-model) (sender constraint, audience
  narrowing, restrictions) ship before scope-less tokens, in both issuers.
- Security decisions are keyed on the authentication chain, never on the scope
  ([security model](../../contributor/security-model.md)). The profile carries
  the chain explicitly so that no validator infers it from scope.
- Offline validation means revocation takes effect at expiry unless a validator
  checks live. The 15-minute lifetime is the bound; each operator accepts it
  per service ([ADR 0026 §13](../../adr/0026-oauth2-oidc-provider.md), the
  revocation gate).
- The issuer allowlist in the middleware is the trust boundary. An issuer that
  is not listed is rejected, and `alg` is pinned per issuer.

## Dependencies

- `keystonemiddleware` offline validation framework
  ([phase 1](../roadmap.md#phase-1)).
- For the SPIFFE sender constraint: [SPIFFE for the control plane](spiffe.md).

## Open questions

1. **Profile ownership.** Is the profile defined in `keystone-specs` and
   implemented by IAM, or does IAM's ADR 0049 format become the profile with
   Keystone adapting to it?
2. **New format or extended JWS?** Does Keystone add a new provider, or extend
   the existing JWS provider with a scope-less option and the new claims? The
   existing JWS payload uses `openstack_*` claim names that differ from ADR 0049.
3. **Reference token or self-contained?** ADR 0049 keeps roles out of the token
   and resolves them live. Does the profile do the same for both issuers, so
   that offline validation proves identity only?
4. **Gates in Keystone.** Must Keystone support DPoP, SPIFFE binding and
   `restrictions` before it issues scope-less tokens, or may it issue scoped
   JWTs only until it does?
5. **Key discovery for Keystone.** JWKS endpoint, filesystem repository, or
   both? Does Keystone need per-domain keys as IAM has, or one issuer per
   deployment?
6. **Issuer identity in mixed deployments.** One `iss` for the deployment, or
   one per implementation? This decides whether a mixed deployment looks like
   one identity service to clients.
7. **Revocation.** Does the middleware consult revocation events for the
   profile at all, or is the lifetime the only bound?
8. **What the middleware hands to the service** for a scope-less token: no
   `X-Project-Id`, or the requested target as a client assertion (vision §5.2)?
   This overlaps with [service-side authorization](service-authz.md).

## Work items

- Draft the profile and propose it upstream.
- Keystone: issuance, key publishing, gates.
- IAM: align ADR 0049 with the profile; trust Keystone as an issuer.
- `keystonemiddleware`: profile validation, issuer allowlist, `cnf`.
- `keystoneauth1`, `openstacksdk`: scope-less request, audience, DPoP,
  `OpenStack-Target`.
- Devstack jobs: profile issued by each identity service, validated at a
  service.

## References

- [Vision §4.3, §5](../../vision.md#public-api-jwt)
- [Roadmap streams B and C](../../roadmap.md#stream-b)
- [ADR 0026](../../adr/0026-oauth2-oidc-provider.md),
  [ADR 0043](../../adr/0043-oauth2-dpop.md),
  [ADR 0049](../../adr/0049-oauth2-jwt-as-keystone-token.md)
- RFC 9068 (JWT profile for OAuth 2.0 access tokens), RFC 9449 (DPoP)
