# `keystone-manage` administration command

`keystone-manage` performs administrative operations using the configured
database, admin interface, key repositories, or distributed-storage endpoint.

```console
keystone-manage --config /etc/keystone/keystone.conf <command>
```

| Command | Purpose |
| --- | --- |
| `bootstrap` | Create or update the initial domain, project, user, roles, assignments, and optional catalog endpoints. Newly created domain, project and roles are marked `immutable` (see below). |
| `catalog service` | Create, list, show, update, or delete catalog services. |
| `catalog endpoint` | Create, list, show, update, or delete catalog endpoints. |
| `credential setup|migrate|rotate` | Manage credential-encryption keys and re-encryption. |
| `db sync|up|down|status|fresh|refresh|reset` | Manage SQL schema and migrations. Destructive database commands require an explicit operational review. |
| `oauth2 client create|list|show|update|delete|rotate-secret` | Manage OAuth2 clients through the admin socket (`--domain`, `--format text|json`). `create` prints the one-time secret of confidential clients. |
| `oauth2 session list` | List the sessions (refresh token families) of a `--user` in a `--domain` (`GET /v4/oauth2/{domain_id}/sessions`). |
| `oauth2 session revoke` | Revoke the refresh token families of `--user`, `--client` or `--all` of a `--domain` (`POST /v4/oauth2/{domain_id}/revocations`). |
| `oauth2 signing-key ensure` | Provision a missing domain signing key. |
| `oauth2 signing-key rotate|confirm-rotate` | Perform signing-key rotation (`--emergency` stages it for dual-control confirmation). |
| `oauth2 signing-key local-emergency list|reconcile` | Inspect and reconcile quorum-loss candidates. |
| `storage cluster init|backup|restore` | Bootstrap, back up and restore the cluster. |
| `storage node join|status|metrics` | Join this host's node to a cluster and inspect nodes. `join` takes the address positionally. |
| `storage peer list|promote|demote|remove` | Manage Raft membership. All take `--cluster-addr`; commands that change the cluster follow the redirect to the Raft leader. `demote` and `remove` hand leadership over first when the target leads. |
| `storage leader transfer` | Hand Raft leadership over to another voter. |
| `storage dek rotate|confirm-rotate` | Rotate distributed-encryption keys. |
| `storage dek local-emergency list|reconcile` | Inspect and reconcile local emergency DEK candidates. |
| `storage site list|add|remove|confirm` | Manage the sites the DEK is wrapped for. |
| `storage feed-grant list|set|revoke` | Manage change-feed grants. |
| `storage quarantine clear` | Clear a quarantined partition. |
| `token setup|rotate` | Initialize or rotate the Fernet token repository. |

Use `<command> --help` before execution. Follow the linked administrator runbook
for [Fernet tokens](../tokens/fernet.md),
[OAuth2/OIDC](../features/oauth2.md), or
[distributed storage](../storage/distributed.md); command help describes
syntax, while the runbook describes ordering and safety constraints.

## Operator approval

With `[operator_approval] enabled = true` the commands using the admin interface
ask for a FIDO2 signature of an operator. See
[Operator approval](operator-approval.md).

## Immutable bootstrap roles

`bootstrap` creates the `admin`, `manager`, `member` and `reader` roles with the
resource option `immutable: true`, as Python Keystone does. Update and delete
requests for an immutable role are rejected with `403 Forbidden` until an
administrator clears the option by setting `options.immutable` to `false` in an
update request. The default domain and the bootstrap project are not immutable.

Roles that already exist are left untouched, so re-running `bootstrap` on an
existing installation does not protect them. To protect an existing role, set
the option explicitly:

```console
openstack role set --immutable <role>
```
