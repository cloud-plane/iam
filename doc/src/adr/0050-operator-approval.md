# 50. Operator approval of admin CLI requests

Date: 2026-12-24

## Status

Proposed

## Context

`keystone-manage` talks to the admin interface, a Unix socket protected by
SPIFFE mTLS and optionally by `SO_PEERCRED` (`peer_uid`, `peer_gid`). Both
identify the _workload_ that runs the CLI, not the person using it. In the
Kubernetes deployments `admin_svid` is the identity of the Keystone pod itself,
so anyone who can `kubectl exec` into that pod is system admin, and the audit
trail cannot tell operators apart.

The admin CLI runs inside a container that has no access to the operator's
security key, and the operator's machine should need no additional software.

## Decision

When `[operator_approval] enabled = true`, every request on the admin interface
must carry an approval obtained by signing a server issued challenge with an
operator's FIDO2 key. This is **in addition to** SPIFFE mTLS and peer
credentials, not a replacement.

### Signature format

The operator signs with `ssh-keygen -Y sign -n iam-root` (SSHSIG). Only
`sk-ssh-ed25519@openssh.com` and `sk-ecdsa-sha2-nistp256@openssh.com` keys are
accepted. The server requires both the user-presence (`0x01`) and the
user-verification (`0x04`) flag: `ssh-keygen -Y verify` has no option to demand
them, and the `ssh-key` crate does not check them.

### Protocol

1. `POST /v4/operator_approval/challenges` with an intent. The server answers
   with one line containing the cluster name, the client SVID, the intent, a
   random nonce and the expiry.
2. The operator signs the line on their own machine and pastes the signature
   into the CLI.
3. `POST /v4/operator_approval/approvals` returns an approval ID, which the CLI
   sends in the `X-Keystone-Operator-Approval` header.

Unsigned challenges are not stored. The challenge ID carries the challenge under
a MAC with a key of the running process, so a client cannot fill a table and
lock operators out. A challenge is exchanged for one approval; a mistyped
signature can be retried until it expires. An approval is bound to the SVID that
asked for it. The endpoints and the enforcement exist only on the admin
listener, below the request logging and metrics, so refusals show up there.

### Intents

| Intent                                                               | Covers                                        | Lifetime                           |
| -------------------------------------------------------------------- | --------------------------------------------- | ---------------------------------- |
| `session` with a scope (`bootstrap`, `catalog`, `mapping`, `oauth2`) | Exactly the routes the matching commands call | `approval_ttl`, 300 s              |
| `request` with method, path and body SHA-256                         | That single request, once                     | Until used, at most `approval_ttl` |

No scope covers `DELETE`, replacing a mapping ruleset, changing its rules
(insert, update and delete share one route), signing key rotation, confirmation
and reconciliation, client secret rotation or session revocation. Reads outside
of a scope need a single-request approval too, so that an approval for one area
cannot read, for example, credential blobs.

### State and keys

Approvals are kept in memory on the node that issued them. Approvals therefore
need neither Raft quorum nor the database, and a restart drops them.

Operator keys are listed in `operator_keys_file`, not in the identity backend:
bootstrap works before any user exists, and a database administrator cannot add
an operator. The file is read on every verification and every approved request,
so removing a key takes effect immediately, including for approvals already
granted. A file writable by group or others, a non security key or a key listed
twice makes every verification fail. So does a file the service user owns, could
replace through its directory, or whose directory it owns, unless
`require_protected_keys_file` is turned off for development.

### Audit

Audit records of an approved request carry `operator:SHA256:<fingerprint>` in
`initiator.host.id`. The operator name is only logged.

The exchange and the enforcement also have records of their own. Their initiator
is the client SVID, with the operator in `host.id` once known, and their target
is `session/<scope>` or `request/<method><path>` without the query string.

| Action                                 | Recorded                      | Delivery                                             |
| -------------------------------------- | ----------------------------- | ---------------------------------------------------- |
| `operator_approval/grant`, success     | An approval was granted       | Fail closed: without the record there is no approval |
| `operator_approval/grant`, failure     | A challenge was not exchanged | Best effort                                          |
| `operator_approval/authorize`, failure | An admin request was refused  | Best effort                                          |

Refusals are best effort because anyone who reaches the socket can provoke them,
and they must not delay the records of real changes. They replace the generic
perimeter record of the request. Malformed requests to the two approval
endpoints are only logged.

## Consequences

### What this protects against

A stolen or borrowed admin SVID, and casual use of a shell next to the daemon,
no longer grant administrative access through the API. Administrative changes
are attributable to a person.

### What it does not protect against

Someone who controls the Keystone host or pod can read the database credentials
and key encryption keys from the configuration and bypass the API, change the
daemon's configuration and restart it, or read its memory. Approval is not a
containment boundary against that.

A compromised CLI can ask for a different intent than the operator expects. The
operator has to read the line before signing it. A session approval also allows
every request of its scope; `bootstrap` is equivalent to system admin, and
`mapping` and `oauth2` can be used to obtain it.

### Not covered

- `keystone-manage storage` uses the cluster admin gRPC service, not the admin
  socket. It is the natural next step: comparing operator keys would make its
  dual control about two people instead of two SVIDs.
- `keystone-manage db`, `credential` and `token` work on the database and key
  files directly and cannot be gated by the server.
- Non-interactive automation over the admin socket stops working when approval
  is enabled.

### Cryptography

Verification uses `ssh-key` on the RustCrypto implementations, which are not
FIPS 140-3 validated (OPS-1 in the
[cryptography inventory](../contributor/crypto-inventory.md)).

## Alternatives considered

- **Replacing SPIFFE with operator signatures.** Would drop workload
  authentication and channel protection.
- **WebAuthn in the operator's browser.** Better usability, but needs a web page
  reachable from the operator's machine, so a new listener or a port forward.
  Kept as a future option: a second verifier can produce the same approval
  without changing intents or enforcement.
- **A signature per request.** `bootstrap` makes many requests; operators would
  have to touch the key for each.
- **Tools such as `fido2-assert`, GPG or PIV.** Need extra software.
- **A dry-run `audit` mode.** Left out: without the CLI prompting there is no
  operator to record.
