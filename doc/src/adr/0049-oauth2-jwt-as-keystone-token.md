# 49. OAuth2 JWT as a Keystone token format

**Date:** 2026-11-26

## Status

Proposed

## Reference

Amends ADR 0026 (section 10 phase 0, section 13 stages 2 and 5). Related: ADR
0036 (service delegation), ADR 0041 (OAuth2 sessions), ADR 0043 (DPoP), ADR 0045
(global IAM mesh), ADR 0047 (table version watermarks),
`doc/src/contributor/security-model.md`.

## Context

Keystone has two token systems that do not know each other:

- The token provider (`[token] provider = fernet | jws`) issues and validates
  the tokens of the v3 API. Both formats are _references_: they carry the user,
  the scope and the audit chain, and Keystone resolves everything else on every
  request. The token travels in `X-Auth-Token`.
- The OAuth2 provider (ADR 0026) issues signed JWT access tokens with per-domain
  keys from the `oauth2-key` driver. Keystone itself accepts such a token only
  at `/userinfo`, `/introspect` and as an SVID-bound bearer on the internal
  interface (ADR 0036 section 8.1). Everywhere else the `Auth` extractor reads
  `X-Auth-Token` through the token provider only.

ADR 0026 section 13 plans a migration to JWT, but it leaves Keystone's own API
out and relies on a downstream middleware that is not in this repository. A
deployment therefore cannot move to OAuth2 tokens without changing every client
at once. ADR 0045 adds a second reason to change: a user is authenticated by the
authority they belong to, not by the scope of the token. A token that says who
the user is (`iss`, `sub`) fits that; a format that only works with a local user
record does not.

### Transition from Python Keystone

Running Python Keystone and keystone-rs side by side is meant as a step in
moving from one to the other. How long it lasts is the operator's choice, though
there is less reason for it once the move is done. Both move to the signed JWT,
which is their common base, and the operator chooses which of them is the
identity service. keystone-rs keeps the v3 authentication API so that existing
clients work through the move.

The shared token format is owned by keystone-specs, in the specification
"Scope-less JWT Tokens" (under review). Once it is agreed, this ADR only
implements it. Section 10 lists where the two differ today.

## Decision

The OAuth2 JWT becomes the third token format Keystone issues and accepts. The
switch is seamless: clients keep sending `X-Auth-Token`, and the password and
every other v3 authentication method keep working and return the new format.

### 1. Three formats, one entry point

`X-Auth-Token` may carry a Fernet token, a legacy JWS token or an OAuth2 JWT.
`Authorization: Bearer <OAuth2 JWT>` is accepted in addition and never instead
of `X-Auth-Token`. The SVID-bound bearer path of ADR 0036 is unchanged.

The format is detected from the shape of the credential, without trusting it:

| Credential                                          | Format |
| --------------------------------------------------- | ------ |
| no `.`                                              | Fernet |
| three segments, header without `typ: at+jwt`        | JWS    |
| three segments, header `typ: at+jwt`, payload `iss` | OAuth2 |

The detected format selects exactly one verifier. There is no fallthrough from
one format to the next, and the OAuth2 verifier pins the algorithm to the
domain's configured one (ADR 0026 section 3). A credential that is detected as a
format that is not accepted is rejected as an unauthorized token.

### 2. Issuing and accepting are configured separately

```ini
[token]
provider = oauth2        # fernet | jws | oauth2 (issuing)
accepted = fernet, jws, oauth2   # validating, default: the provider only
```

The issuing `provider` is always accepted and `accepted` defaults to empty, so
an existing deployment behaves exactly as before. A staged migration is
`provider = oauth2` with `accepted` listing `fernet` and `jws`, then removing
them once no old token can be alive (ADR 0026 stage 5). The validation metrics
are labeled with the format of the validated token, not the issuing one, so the
tokens of the old formats can be watched run out. Removing a format is a pure
configuration change.

### 3. The JWT is an anchor, not a bag of roles

Like a Fernet token, the OAuth2 token for Keystone's own API names the user, the
scope and the authentication chain; it does not embed roles. Keystone resolves
the effective roles, the enabled state and the revocation on every request. A
token issued for downstream offline verification (ADR 0026 section 6) keeps its
roles; the two are told apart by the audience (`keystone`, exact).

The format has its own compact claim set. It is not the Python-compatible JWS
layout (`openstack_*` names), which stays the wire format of the JWS driver
only. The claims are `iss`, `sub`, `aud`, `exp`, `iat`, `jti`, `amr` (the
authentication methods), `aid` (the audit ids), the optional `ks_scope`, `chain`
and `cnf`. There is no `nbf` (it would equal `iat`) and no `token_use`: the
exact `aud` and the `typ: at+jwt` header tell the token from the other tokens of
the OAuth2 provider.

`ks_scope` and `chain` are enums with exactly one variant on the wire, so a
token cannot name two scopes or two chain kinds, and a chain fact cannot be read
as a scope:

| Claim      | Wire                                                                                 |
| ---------- | ------------------------------------------------------------------------------------ |
| `ks_scope` | `{"project": id}`, `{"domain": id}` or `{"system": id}`                              |
| `chain`    | `{"trust": id}`, `{"app_cred": id}`, `{"restricted": {...}}`, `{"federated": {...}}` |

The chain is how the user got the token. Absent means a plain authentication.

- `trust` and `app_cred` need a project scope.
- `restricted` is `{"id": id, "renew": true, "rescope": true}` (the flags are
  omitted when false) and needs a project scope. It is the keystone-rs only
  token restriction; its roles are resolved live from `id`.
- `federated` is `{"idp": id, "proto": id, "grp": [group ids]}` and takes no
  scope, a project scope or a domain scope. Only identifiers travel in the
  token, never IdP attributes (ADR 0045 keeps the same line across authorities).
  The groups are the mapping result at login and are frozen for the life of the
  token, as in Fernet; their role assignments are resolved live. A login that
  resolves more than `[token] max_federation_groups` (default 50) fails: the
  list is never truncated, because a dropped group silently drops its roles. A
  server-side session reference (ADR 0041) for large group sets is an open item.
- A federated chain counts as a plain authentication for the on-behalf-of
  exchange of ADR 0036 section 6.2: the user authenticated, nothing was
  delegated.

The scope is an anchor kept for the gradual migration of v3 clients, which
expect a scoped token. It is optional: the unscoped token has no `ks_scope`, and
the scope-less token of the vision document (section 5) is this same format
without it. The claim is not named `scope`, which RFC 9068 reserves for the
space-delimited OAuth2 scopes.

Security decisions are keyed on the authentication chain in the claims
(`DelegationContext`), never on the scope, as the security model requires.

### 4. The `TokenPayload` is what the token resolves to

`TokenPayload` stays the result of decoding, whatever the wire format. The
OAuth2 format adds two things to it, both optional and absent for Fernet and
JWS:

- `cnf` (the DPoP thumbprint, ADR 0043). Decoding puts it on the
  `SecurityContext` (`confirmation`), next to the token it belongs to. The
  extractor enforces the binding exactly as it does for the v4 endpoints; a
  bound token without a matching proof is rejected. A bound token is accepted in
  `X-Auth-Token` or `Authorization: DPoP`, which carries no scheme to tell it
  apart, with a valid proof in both cases. An unbound token cannot be presented
  as `DPoP`. A bound token is not usable on `/v3/ec2tokens`: the endpoint cannot
  bind a token, refuses a `DPoP` header with 400 and, as the request of a bound
  token needs a proof, answers 401 without one. Validating a token with
  `GET /v3/auth/tokens` carries no proof of the subject token, so the response
  exposes `cnf.jkt` for a bound token and the validating service must treat it
  as usable only with a proof of that key.
- the issuing domain (`iss`), needed to pick the verification key.

The binding is a property of the presented token, not of the user's session.
Every path that takes a Keystone token as a credential value (the `token`
authentication method of `POST /v3/auth/tokens`, the `subject_token` of the
token exchange and of the on-behalf-of exchange of ADR 0036) carries it where no
proof of it exists, so each refuses a bound token through one helper
(`token::ensure_unbound`): the exchange would otherwise hand an unbound token or
credential to anyone holding the bytes. Showing or revoking a token by
`X-Subject-Token` mints nothing and is not affected. A token issued from a bound
one is bound only by a proof sent with the issuing request, and a proof sent to
a deployment that does not issue OAuth2 tokens is refused instead of ignored.
Re-scoping a bound token is an open item.

### 5. Which key signs a token issued by the v3 API

The issuer is a domain (`/v4/oauth2/{domain_id}`). A token issued by the v3 API
is signed with the key of the **user's domain**: it always exists and is
deterministic, unlike a scope domain, which a system or unscoped token does not
have. The verifier selects the key by `iss` and `kid`, so a token from another
domain, or from another authority in the mesh (ADR 0045 section 5), is checked
against the keys of its own issuer. The domain must have signing keys; domain
creation provisions them (ADR 0026 section 3) and the `default` domain is
provisioned at bootstrap. Issuing fails closed when the keys can neither be
found nor provisioned (below).

Keys are provisioned lazily. The `default` domain is seeded at bootstrap, not
created through the API, and the provisioning of a new domain is asynchronous,
so a domain may have no keys when its first user logs in. Issuing then
provisions them (idempotent) and signs, instead of failing the login.
Verification never provisions: no keys for an `iss` is an invalid token.

The verifier pins the algorithm to the configured `[oauth2] signing_algorithm`
(ADR 0026 section 3). Changing it invalidates the live tokens of the previous
algorithm, so it is a migration step like removing a format from `accepted`.

Errors keep their meaning: a token that does not verify is an unauthorized
token, while a key store outage is a server error, not an invalid token.

### 6. Validation order

1. Detect the format and check it is accepted.
2. Verify signature, `iss`, `aud`, `exp`/`nbf` and the algorithm.
3. Check the `jti` against the revoked-`jti` set and the audit chain against the
   revocation provider, as for Fernet (ADR 0047 watermarks keep this cheap).
4. Build the `SecurityContext` from the authentication chain and resolve the
   user, scope and roles live.

### 7. Revocation and expiry

Because roles and state are resolved live (section 3), the revocation semantics
of Fernet are preserved on Keystone's own API, and no revocation window is
introduced there. The window of ADR 0026 section 11 applies to downstream
services that verify offline, as before.

A user's own `openstack:api` token (section 9) has no roles to resolve; what it
rests on is checked on each request and on introspection. Revoking its `jti`,
disabling the user or domain, or withdrawing `openstack:api` from the client
ends it at once. So does revoking the refresh family it names (`fid`), and with
it whatever revokes families: withdrawing consent, changing the password,
revocation by an administrator and refresh token reuse detection. A token of a
client without the `refresh_token` grant names no family, and for it consent
withdrawal and a password change take effect only at `exp`.

### 8. Deprecation of JWS and Fernet

Neither format is converted: they stay as separate drivers behind the
`TokenBackend` trait. They are retired by removing them from `accepted`, after
the last token has expired. JWS keeps being the Python-parity format and nothing
more.

### 9. Access tokens of the OAuth2 provider as bearers

Three access tokens of the OAuth2 provider (`aud: openstack-apis`,
`token_use: access`) are accepted as `Authorization: Bearer` (or `DPoP`) on
Keystone's own API: the plain `client_credentials` token, the token exchanged
for an external assertion (#1266) and a user's own `openstack:api` token
(#1265). None is a Keystone token and none goes through the token
provider; the extractor recognises them by `token_use: access` and verifies them
as ADR 0026 section 5 does (issuer, per-domain keys, algorithm, `aud`, `exp`,
revoked `jti`).

The token is an anchor, checked against live state on every request. Keystone
never grants the roles it carries (`roles`, `scope_roles`); those claims are for
services that verify the token offline.

- `client_credentials`: Keystone re-runs the client through the mapping engine,
  as `/token` did. The request is refused when the client is disabled, no longer
  has the `client_credentials` grant or lives in another domain than the issuer,
  when the ruleset version differs from `keystone_ruleset_version`, or when
  `sub` is not the principal the mapping now yields.
- External assertion exchange: the assertion is not kept, so the mapping cannot
  run again. The chain the token names is evaluated as `/introspect` does (ADR
  0026 section 12): client and grant, identity provider, ruleset version, mapped
  user, roles and scope. The token names the rule that matched, and the roles
  are those this rule of the live ruleset assigns on the token's scope, with
  names read from the role store. The context does not outlive the token.
- A user's own token (unscoped, no roles, no delegation or exchange chain): the
  client must still be allowed to request `openstack:api`, the refresh family
  the token names (`fid`) must not be revoked, and the user and their domain
  must be enabled, as `/introspect` checks. The context is
  `AuthenticationContext::OAuth2AccessToken`, unscoped and without roles. A
  request may name a target (below), for that request only (vision section
  5.1); the context refuses a trust scope.

A sender-constrained token (`cnf`) needs a proof like any other.

Not accepted: delegated tokens (service grant, on-behalf-of), which keep the
SVID-bound path of ADR 0036 section 8.1, and the OIDC access token, whose
audience is a `client_id`.

#### Authority of a user's token

Every client, the `openstack` CLI included, is an application that holds a token
for a user. The token carries what the user may do, except the operations on the
user's own account and secrets, which the user grants separately. Two questions
are kept apart:

- **Which roles does the subject hold here?** Decided by the scope or the target
  of the request and by the ordinary role rules. Nothing in it is specific to
  applications. Without a scope there are no roles and role rules do not match.
- **May an application do this for the user?** Decided per operation, as below.
  It does not depend on the scope.

So an `admin` acting through an application reaches what that `admin` reaches.
`admin` on one project is effectively a global `admin` today, a known limitation
of Keystone with or without applications, which only the move to scope-less
authorization can fix. The interim `not user_access_token.presented` clauses on
`admin` rules are removed.

##### Protected policies

A policy is protected when it reveals a secret or changes who can act as the
user later:

- reading a secret that is still retrievable: `credential` show and list (the
  decrypted `blob`) and EC2 credential reads;
- creating or changing a credential (TOTP seeds included), passkey,
  application credential, API key or OAuth2 client secret;
- deleting a credential (removing a TOTP seed removes a second factor);
- creating or deleting a trust or a service grant;
- revoking a consent or a session;
- creating or deleting an identity link;
- creating or changing what accepts external logins: federation identity
  providers, mapping rulesets, `k8s_auth` instances and domain configuration.

**Every** `allow` rule of a protected policy, owner and role rules alike,
requires `account_access`:

```rego
# common.user_access_token
account_access if not presented

account_access if "openstack:account" in input.credentials.oauth2_scopes

# identity/credential/show
allow if {
	not input.credentials.is_delegated
	input.existing.credential.user_id == input.credentials.user_id
	user_access_token.account_access
}
```

The role rules need it too: without it an `admin`'s application would read the
admin's own secrets through the `admin` rule, and could register a passkey for
another user. The condition is positive, so a missing scope refuses.

A policy that is protected only for some inputs, as `identity/user/update`
updating the caller's own record (password and MFA options among it), applies
the condition to those inputs.
`POST /v3/users/{id}/password` takes no token and requires the original
password, so it needs no condition.

Secrets should become not retrievable; a policy whose read no longer returns
one drops the condition.

All other policies need no change for this: an application may do what the
user may.

##### The `openstack:account` scope

A client asks for the scope `openstack:account` together with `openstack:api`.
The client must be registered for it, and the consent screen shows it as a
separate item (managing credentials and sign-in methods). The access token
carries the granted scopes in the `scope` claim (RFC 9068), which it does not
have today. Issuing and every request check that the client is still allowed to
request `openstack:account`, as for `openstack:api`. Token exchange and
on-behalf-of never carry it over. It only satisfies `account_access`: the
policy still checks ownership and roles.

The audience does not change. It names the server a token is for, and the
account operations are not a server of their own.

A command line client should ask for it only for the commands that need it, so
that the token it keeps cannot read secrets.

##### What goes where

An OAuth2 scope is not an OpenStack scope. The first is what the user lets a
client do; the second is where a request acts. Each fact has one carrier:

| Fact                                    | Carried by                                    | Decided      |
| --------------------------------------- | --------------------------------------------- | ------------ |
| Who                                     | `sub`                                         | at issue     |
| Which service accepts the token         | `aud`                                         | at issue     |
| What the client may do for the user     | OAuth2 `scope`                                | at consent   |
| Where: project, domain or system        | `OpenStack-Target`                            | each request |
| Roles                                   | resolved live, never in the token             | each request |

- An OAuth2 scope never names a target, a role or a list of operations.
  `openstack:account` is the only scope that grants a privilege. Groups of
  operations as scopes would rebuild roles in the token request, with two places
  deciding what is allowed.
- A client that must be limited to some targets or operations gets
  `restrictions` (vision section 5.4), not a scope.
- A resource indicator (RFC 8707 `resource`, rejected today) may later be added
  to choose `aud`. It names a service only. A URI naming a project or a domain
  is refused: it would bring back one token per target.

##### No gate in Rust

The decision is taken in Rego. Rust copies the scopes of the token into
`input.credentials.oauth2_scopes`. The allowlist of the interim gate
(`preflight_denial`) for user tokens is removed, together with its list of
policy names.

This makes a policy **open** to applications unless it says otherwise:

- A new secret-handling policy, or a new rule in a protected one, that lacks
  `account_access` is open. Each policy therefore declares in its package
  `METADATA`, as `custom.account_access`, whether it is `required`,
  `conditional` or `open`. A test runs every policy with an application token,
  for owner and for role credentials, and fails for one that declares nothing or
  does not behave as it declares. Policy names are not listed in the code.
- A custom or outdated policy bundle does not have the condition. Operators
  must update their policies with the binary; this needs a release note.

##### Target of a request

A request may name its target in the `OpenStack-Target` header
(`project="<id>"`, `domain="<id>"` or `system-scope="all"`; names and the
`resource` member are refused for now). Keystone binds that request's copy of
the token context to the target: the target must exist and be enabled, the
scope is checked against the chain, and the effective roles are resolved live
for this request. A subject without roles on the target, and an unknown
target, both get 403. The token itself stays unscoped, and nothing of the
roles is stored. Any other credential keeps its own scope, and a header naming
another one is a 400.

`crate::auth::request_target::check_operation` is the internal check ("may this
subject do this operation on this target"); it runs on the live role lookup
today and is where a permission engine takes over.

##### Not covered

- The policies only cover what goes through policy enforcement. A handler that
  authenticates a caller and enforces no policy is not covered.
- A granted `openstack:account` scope lasts as long as the token family. Requiring a
  recent authentication for protected operations is left for later (open item
  6); `amr` alone does not meet it.
- The condition applies to the tokens of section 9 that an application holds for
  a user. A v3 password login and the other v3 methods are not such tokens,
  whatever their format, so they reach protected operations without the scope.
  Only an operator who stops offering those methods closes that way in.
- Role grants and group membership are not protected policies. An application
  with `openstack:api` alone, used by someone who may grant roles, can grant
  them, also to another user it controls. The scope limits what a well-behaved
  application gets; it does not contain a hostile one (open items 9 and 10).
- A client may also be narrowed to certain targets and operations
  (`restrictions`, vision section 5.4). `client_id` stays in the authentication
  context and in audit records.

### 10. Differences from the shared token profile

The format of section 3 is the starting point of the profile and does not yet
follow it:

| Subject     | This ADR                                   | Profile                                                                                                                          |
| ----------- | ------------------------------------------ | -------------------------------------------------------------------------------------------------------------------------------- |
| Audience    | `keystone` on a token issued by the v3 API | service types, or `openstack-apis` when not narrowed                                                                             |
| Client      | no `client_id` claim                       | `client_id` is required; `urn:openstack:client:direct-login` without an OAuth2 client, and registration rejects `urn:openstack:` |
| Application | no chain kind                              | chain kind `application` for a token of an OAuth2 client                                                                         |
| Groups      | only in the `federated` chain, ids only    | `groups` claim, ids with their domain                                                                                            |
| Roles       | kept in tokens for offline verification    | the token never carries roles                                                                                                    |
| Issuer      | one issuer per domain                      | the same is allowed, but the URL template must be declared                                                                       |

A service that follows the profile rejects a token with `aud: keystone`, so the
audience has to change before such a service is used. The profile also asks an
identity service to reject a subject or a group that the issuer of the token
cannot assert. Keystone resolves roles only on its own API today, so this
applies once it answers role queries for other services.

## Implementation plan

1. **Config and detection.** Add `oauth2` to `TokenProviderDriver`, the
   `accepted` list, and a format sniffer in the token service. `TokenService`
   holds a backend per accepted format instead of a single driver.
2. **Async OAuth2 backend.** The `TokenBackend` trait is synchronous and
   stateless; the OAuth2 keys are neither (per-domain, raft backed). The format
   is a driver of its own, `token-driver-oauth2`, behind a dedicated async trait
   `TokenFormatBackend` (`decode` and `encode` take the service state; `decode`
   returns the token and the `cnf` of the verified claims, so the sender
   constraint is never re-read from the credential). `TokenService` holds it
   next to the sync backends, so the trait and the drivers of Fernet and JWS are
   not changed. A JWKS cache over the `oauth2-key` provider is open item 2.
3. **Issuing.** `issue_token_context` mints the OAuth2 JWT for
   `provider = oauth2`; every authentication method that returns a token keeps
   doing so.
4. **Extractor.** `X-Auth-Token` and `Authorization: Bearer` route to the token
   service; the DPoP check moves in.
5. **Docs and metrics.** The format label on the token metrics (ADR 0031), the
   admin guide and the migration runbook.

## Consequences

### Positive

- One switch (`provider = oauth2`) moves a deployment to OAuth2 tokens with no
  client change; the old tokens keep working until they expire.
- The same token is usable by Keystone and, with the downstream audience, by
  services that verify it offline.
- Fits the mesh: a token names its issuer, so a foreign authority's token is not
  a special case.

### Negative

- A JWT is larger than a Fernet token; the sizes against typical header limits
  must be measured and documented.
- Two key lifecycles (OAuth2 per-domain and Fernet/JWS filesystem) run during
  the migration, as in ADR 0026 section 11.
- Token validation by the extractor becomes async in the key lookup; the JWKS
  cache must be invalidated on rotation and on emergency rotation.

## Open items

1. Token size against header limits of the common services.
2. A JWKS and revocation cache for validation. Every validation reads the
   domain's keys and revoked `jti` set, and a forged `iss` costs a lookup. A
   cache must be dropped on rotation and, at once on every node, on emergency
   rotation, which needs a cross-node signal (ADR 0047 watermarks) and a
   negative cache for unknown issuers. A point lookup of the `jti` replaces
   loading the set.
3. Re-scoping of a DPoP-bound token (the `token` method refuses it).
4. Server-side session reference for federated logins with many groups.
5. Mesh: the issuer registry for foreign `iss` (ADR 0045 section 5).
6. How a client asks for, and Keystone verifies, a fresh authentication for a
   protected operation (section 9).
7. Settled. The read-only rule of service delegation (ADR 0036 section 8.1) is
   in Rego. `bind_target` stays in Rust and accepts `OpenStack-Target` only from
   a user's own token: it builds the request context before any policy is
   chosen, and keeps the scope of every other credential, which is part of what
   authenticated it, unchanged. That is an invariant of the authentication
   chain, not a decision about one operation.
8. Whether an `admin` or domain `manager` acting through an application needs
   `openstack:account` to manage other users. Today `identity/user/update`
   needs it only for the caller's own record, so the application can
   set another user's password, create a user with a password, or change a
   user's options (MFA rules included), and then sign in as that user. This
   fits the reason a policy is protected (section 9: it changes who can act as
   a user later), and is inconsistent with passkey registration for another
   user, which already needs the scope. Requiring it would also mean that
   command line and automation clients ask for it for routine user
   administration.
9. Whether to add a second scope, `openstack:identity_admin`, for the
   operations on other users and on the login configuration, and leave
   `openstack:account` for the caller's own record and secrets. It would also
   answer item 8. A trial implementation showed that it is feasible. To decide
   first: which operations it covers, and that a new policy is not open to it by
   default.
10. Whether role grants and group membership need a scope of their own. Without
    it, items 8 and 9 do not stop an application from raising privileges.
