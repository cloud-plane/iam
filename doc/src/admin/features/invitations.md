# Domain member invitations

Domain member invitations ([ADR 0046](../../adr/0046-domain-member-invitations.md))
let a domain manager offer role assignments on a domain to a person, who
accepts with their own account. The person keeps their own domain and
identity; accepting adds assignments, it never copies or moves a user.

> **Status:** the create, list, show and revoke endpoints are implemented.
> Accept, decline, the invitee-side list, group grants, delivery of the link
> and the retention sweep are not yet. Invitations are disabled by default and
> need the Raft storage backend.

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
