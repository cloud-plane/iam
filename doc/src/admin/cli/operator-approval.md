# Operator approval

With operator approval enabled, `keystone-manage` asks a named operator to sign
with a FIDO2 security key before it can use the admin interface. See
[ADR 0050](../../adr/0050-operator-approval.md) for what this does and does not
protect against.

## Enroll an operator

On the operator's machine, create a key that requires a PIN:

```console
ssh-keygen -t ed25519-sk -O verify-required -f ~/.ssh/id_ed25519_sk
```

Add the public key to the operator keys file of the server, one operator per
line as `<name> <key type> <base64 key>`:

```text
alice sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t...
bob   sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29t...
```

List at least two keys, so that a lost key does not lock you out. The file must
not be writable by group or others, and the service user must not own it, own
its directory or be able to write there; otherwise every approval is refused.
In Kubernetes mount it read-only, for example with `defaultMode: 0444`.
Removing a line revokes the key at once, including approvals it already has.

## Enable it

```ini
[operator_approval]
enabled = true
# Shown in every challenge.
cluster_name = prod
operator_keys_file = /etc/keystone/operator_keys
# Only for development, where one user runs the service and owns the file.
# require_protected_keys_file = false
# Seconds to sign a challenge, and lifetime of an approval.
challenge_ttl = 180
approval_ttl = 300
```

The daemon and `keystone-manage` must both read this section. `enabled` is read
at start-up.

## Approve a command

```text
$ keystone-manage catalog service list
Operator approval required. On your own machine run:

  ssh-keygen -Y sign -f <your FIDO2 key> -n iam-root

Enter the PIN when asked. Only then paste the line below, press Enter and Ctrl-D,
and touch the key. Check that the line says what you intend to do.

iam-approve v1 cluster=prod client=spiffe://... session scope=catalog nonce=... expires=...

Paste the signature here:
```

Paste the whole block from `-----BEGIN SSH SIGNATURE-----` to
`-----END SSH SIGNATURE-----`.

`ssh-keygen` asks for the PIN **before** it reads the line. A line pasted
first is taken as the PIN, and the signature is then refused.

A line starting `session` allows every request of that scope until it expires. A
line starting `request` allows one request; its method and path are in the line.
Deletions, changes to mapping rules and rulesets, key and secret rotation and
revocations are always approved one request at a time.

## Audit records

Granted approvals, refused signatures and refused requests each produce a CADF
record with action `operator_approval/grant` or `operator_approval/authorize`;
see [ADR 0050](../../adr/0050-operator-approval.md#audit). If the audit pipeline
is down, no approval is granted.

## Platform notes

`ssh-keygen` needs FIDO2 support. The OpenSSH shipped with macOS lacks it; use
another build, for example from Homebrew.

## Troubleshooting

| Message | Cause |
| ------- | ----- |
| `signature verification failed` | The line was altered, typed before the PIN, or signed with another namespace |
| `did not verify the user` | The key was created without `-O verify-required` |
| `unknown or expired challenge` | Signing took longer than `challenge_ttl`, the server restarted, or the challenge was already used: run the command again |
| `operator keys file cannot be used` | See the reason in the server log and the rules above |
| `auditing is unavailable` | The audit writer stopped; see the server log |
