# Domain member invitations

Domain member invitations ([ADR 0046](../../adr/0046-domain-member-invitations.md))
let a domain manager offer role assignments on a domain to a person, who
accepts with their own account. The person keeps their own domain and
identity; accepting adds assignments, it never copies or moves a user.

> **Status:** create, list, show, revoke, accept, decline and the invitee's
> own list are implemented. Preview, group grants, delivery of the link, rate
> limits, the retention sweep, the sweeper for stuck accepts and the
> provenance tag on granted assignments (ADR §7) are not yet. Email-constrained
> invitations cannot be accepted until the `verified_email` user attribute
> (ADR §4a) exists. Invitations are disabled by default and need the Raft
> storage backend.

## Enabling

```ini
[invitations]
enabled = true
# Pending invitations allowed per target domain.
max_pending_per_domain = 1000
# Seconds an ended invitation stays visible before the sweep removes it.
retention = 7776000
```

## API

All paths are below `/v4/domains/{domain_id}/invitations`.

| Method   | Path               | Purpose                                                      |
| -------- | ------------------ | ------------------------------------------------------------ |
| `POST`   | `/`                | Create. The response carries the token, shown once.          |
| `GET`    | `/`                | List in every state, `?state=` filters. Never lists tokens.  |
| `GET`    | `/{invitation_id}` | Show.                                                        |
| `DELETE` | `/{invitation_id}` | Revoke a pending invitation. The record stays as `revoked`.  |

Create body:

```json
{
  "invitation": {
    "invitee": { "type": "email", "email": "dana@example.com" },
    "grants": [{ "type": "domain", "role_ids": ["<role id>"] }],
    "lifetime_secs": 259200
  }
}
```

`invitee` is `email` (a delivery address and match constraint, stored only as
a hash and never returned), `link_only` (whoever redeems the link first) or
`user` (a named user). Grants are `domain` or `project` roles; group grants are
not supported yet.

### Answering an invitation (`/v4/invitations`)

| Method | Path       | Purpose                                                              |
| ------ | ---------- | -------------------------------------------------------------------- |
| `GET`  | `/`        | The caller's own invitations, in every state (user references only). |
| `POST` | `/accept`  | Accept with `{"invitation": {"token": "..."}}`.                      |
| `POST` | `/decline` | Decline. Only the named invitee; link-only cannot be declined.       |
| `POST` | `/preview` | Unauthenticated: domain name, role names and expiry of a pending one. |

Accepting requires a fresh interactive login: password, TOTP, WebAuthn or
OIDC, issued within the invitation's `max_auth_age_secs` (default 600). A
token derived from another token, an application credential, a trust, a
service grant or a restricted token is refused. The inviter cannot accept their
own invitation. At accept time the provider checks again that the inviter is
enabled and still allowed to make the offer; if not, the invitation is revoked.
Accepting twice grants nothing twice.

`preview`, `accept` and `decline` are rate limited per source address. The
preview needs no login so the recipient can see what is on offer before signing
in. It answers 404 for any token that is unknown, ended, expired or belongs to a
disabled domain.

### Background sweep

A leader-only janitor runs every `[invitations] janitor_interval` seconds
(default 3600). It marks lapsed pending invitations as expired, finishes
accepts stuck longer than `accepting_timeout` (default 300 seconds), and deletes
ended invitations older than the retention period.

## Who may invite

- The caller must be a manager or admin of the domain **by current role
  assignment**, and authenticated by an interactive login (password, TOTP,
  WebAuthn, OIDC, or a token derived only from those). Trusts, application
  credentials, service grants, restricted tokens and workload identities are
  refused.
- An invitation never offers a role the inviter does not hold. For a project
  grant the inviter's roles on the project and on its domain count.
- Creating an invitation does not reveal whether the invitee exists.

The OPA policies are `policy/invitation/*.rego`; the provider re-checks the
role assignments, so a scoped token alone is not enough.
