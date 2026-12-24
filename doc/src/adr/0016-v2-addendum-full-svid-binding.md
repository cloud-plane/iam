# ADR 0016-v2 Addendum: Full SPIFFE ID Bindings for Storage Peers

Date: 2026-12-24

## Status

Accepted

**Amends:** [ADR 0016-v2](0016-v2-raft-storage.md) §4.1 and the SPIFFE mode of
the [peer roles addendum](0016-v2-addendum-peer-roles.md). The RPC matrix and the
static-TLS mode of that addendum are unchanged.

## Context

In a federated SPIRE deployment storage nodes get identities such as
`spiffe://region1.prod.cloud/iam/node1` and
`spiffe://region2.prod.cloud/iam/node1`. SPIFFE mode assumed a single naming
scheme instead:

- A role could be derived from the path `<spiffe_path_prefix><role>`. In a trust
  domain without `peers` entries, any registrar of that domain could therefore
  mint a `node` or operator identity, whatever `allowed_peer_svids` said.
- A node picked its own SVID by path only, guessed from the first
  `allowed_peer_svids` entry or from the prefix. That fails when every node has a
  different path.
- A dialing node accepted any SVID of a trusted domain as the server. With
  federation this covers every workload of every federated domain.

## Decision

In SPIFFE mode every storage identity is named by its full SPIFFE ID. Nothing is
derived from the shape of a path.

1. **Inbound roles** come from `peers` only. A SVID that is not listed has no
   role. This includes the operator: its SVID is listed with the operator role.
2. **Own identity** comes from `identities` only, matched on the full SPIFFE ID.
   A node without an identity for the `node` role refuses to start. The same
   SVID is used for the Raft listener, peer connections, `keystone-manage storage
   join` and the Transit certificate login.
3. **Outbound server verification:** a node (and `keystone-manage`) accepts as a
   server only an SVID that `peers` binds to the `node` role.
4. `allowed_peer_svids` and `spiffe_path_prefix` are removed. There is no
   deprecation period.
5. `peers` must bind at least one SVID to `node`, also when `dev_mode = true`:
   without one no peer is accepted.
6. There are no wildcard or prefix patterns in `peers` or `identities`.

`peers` may be identical on all nodes; it then lists every node, including the
local one. `identities` differs per node unless the nodes share one SVID.

```toml
[distributed_storage]
trust_domains = "region1.prod.cloud,region2.prod.cloud"

[[distributed_storage.peers]]
svid = "spiffe://region1.prod.cloud/iam/node1"
roles = ["node"]

[[distributed_storage.peers]]
svid = "spiffe://region2.prod.cloud/iam/node1"
roles = ["node"]

[[distributed_storage.peers]]
svid = "spiffe://region1.prod.cloud/iam/operator"
roles = ["storage-operator"]

[[distributed_storage.identities]]
svid = "spiffe://region1.prod.cloud/iam/node1"
roles = ["node"]
```

## Consequences

- `peers` is read at startup. Adding a new SVID needs a configuration change and
  a restart of the existing nodes. Nodes that share one SVID per trust domain can
  be added without it.
- Federation itself (trust bundles, `federatesWith` on SPIRE registrations) stays
  a deployment task.
- All nodes that share a SVID remain one identity; the limits on `node_id`
  binding described in the peer roles addendum still apply.
