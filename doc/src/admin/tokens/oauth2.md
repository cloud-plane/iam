# OAuth2 JWT tokens

`provider = oauth2` makes the OAuth2 JWT the token of the Keystone API (ADR
0049). Clients keep sending it in `X-Auth-Token`; `Authorization: Bearer` is
accepted in addition. Password authentication and every other v3 method keep
working and return the new format.

The token names the user, the scope and the authentication chain. It carries no
roles: Keystone resolves roles, the enabled state and revocation on every
request, as for Fernet.

## Configuration

```ini
[token]
provider = oauth2
accepted = fernet, jws
expiration = 3600
```

- `provider` is the format Keystone **issues**: `fernet` (default), `jws` or
  `oauth2`. The issuing format is always accepted.
- `accepted` lists further formats Keystone **validates**. It defaults to empty,
  so an existing deployment behaves exactly as before.

The format of a presented credential is detected from its shape and selects
exactly one verifier. A format that is not accepted is rejected as an
unauthorized token; there is no fallthrough to another format.

## Keys and issuer

A token is signed with the active OAuth2 key of the **user's domain** and its
`iss` is `{public_endpoint}/v4/oauth2/{domain_id}`. Set
`[DEFAULT] public_endpoint`: the issuer is never taken from a request header.
The domain must have signing keys (provisioned when a domain is created, see the
[OAuth2 guide](../features/oauth2.md)). Issuing fails closed when they are
missing, so check that the `default` domain has keys before switching.

The Fernet and JWS key repositories are only needed while those formats are
issued or accepted.

## Migrating from Fernet or JWS

1. Set `provider = oauth2` and `accepted = fernet, jws` (only the formats in
   use). New tokens are OAuth2 JWTs; old ones keep working until they expire.
2. Watch the token validation metrics: they are labelled with the format of the
   validated token, so the old formats can be seen running out.
3. After `expiration` (plus any rescope chain you allow) has passed, remove the
   old formats from `accepted`. This is a configuration change only.

To go back, set `provider` to the old format and keep `oauth2` in `accepted`
until the JWTs have expired.

## DPoP

`POST /v3/auth/tokens` with a `DPoP` proof header returns a token bound to the
proof key (`cnf.jkt`, ADR 0043). A bound token is accepted only with a valid
proof for every request, in any scheme (`X-Auth-Token`, `Bearer` or `DPoP`); an
unbound token cannot be presented as `DPoP`. The proof, replay cache and nonce
options are the `[oauth2] dpop_*` options of the
[OAuth2 guide](../features/oauth2.md). Other issuing flows (federation, k8s,
EC2, WebAuthn) return unbound tokens.

## `client_credentials` access tokens as bearers

The access token of the `client_credentials` grant (`aud: openstack-apis`) is
accepted as `Authorization: Bearer` on the Keystone API. It is not a Keystone
token: Keystone verifies it, then runs the client through its mapping ruleset
again. The token is refused when the client is disabled, lost the grant, the
ruleset changed since issuance, or the mapping no longer yields the same
principal. The roles in the token are ignored.

## External JWT exchange tokens as bearers

The access token of an external JWT [token exchange](../features/oauth2.md) is
accepted the same way, so a workload or CI job can call the Keystone API with it.
Keystone checks on every request that the client, identity provider, mapped user,
roles and scope still exist and are enabled, and that the mapping ruleset has not
changed since issuance. The roles are those the matched mapping rule assigns on
the one project or domain the token is scoped to; the roles listed in the token
are ignored. The token expires with the assertion (at
most about five minutes later). Its `aud` must include `identity` or
`openstack-apis`.

## Token size

A JWT is larger than a Fernet token. Check the header size limits of the
reverse proxies and services in front of Keystone (typically 8 KB) before
switching, and keep the scope and the audit chain of the tokens you issue small.
