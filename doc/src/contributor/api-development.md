# API Development

Keystone-NG follows domain-driven crate boundaries:

- `crates/keystone` owns the service binary and HTTP handlers.
- `crates/core` owns domain providers and backend traits.
- `crates/core-types` owns shared domain structures.
- `crates/api-types` owns request and response structures.
- `crates/*-sql` and `crates/*-raft` own persistence drivers.

## Handlers and Types

Place v3 and v4 handlers below the owning API module, keep one handler per
module, and register it with the domain's `openapi_router()`. API request and
response types belong in `crates/api-types` so the OpenAPI document follows the
implementation.

CRUD handlers require tests for valid authentication with positive and negative
policy decisions and for invalid authentication.

## Backend Traits

Use the established CRUD names: `create_<resource>`, `get_<resource>`,
`list_<resources>`, `update_<resource>`, and `delete_<resource>`. Keep each
driver in the crate belonging to its domain and storage technology.

## Policies

Policy files use `policy/<domain>/<resource>/<action>.rego`. List handlers must
run collection policy and then re-check each returned item with its read policy.
Never send decrypted secrets to OPA. Read the [security model](security-model.md)
before changing authentication, scope, delegation, credentials, tokens, or
policy input.

Declare in the package `METADATA` of every new policy, as `operation`, whether
it is a `read` or a `write`. Every `allow` rule of a `write` needs
`service_delegation.write_access`, which closes it to services acting for a user. Add
`violation contains service_delegation.refusal if service_delegation.delegated_service`
so that they learn why. Use
`write` too for a read that services must not reach
([ADR 0036](../adr/0036-service-delegation.md) section 8.1);
`test_write_policies_refuse_service_delegation_in_every_rule` in
`crates/policy-regorus` checks both.

Declare in the same place whether an application
needs the `openstack:account` scope:

```rego
# METADATA
# custom:
#   account_access: open
#   operation: read
package identity.widget.list
```

Use `required` when the operation reveals a secret or changes who can act as the
user later, `conditional` when only some inputs do, else `open`. With `required`
or `conditional`, add `user_access_token.account_access` to the rules and a case
per rule to `policy/oauth2_access_token/protected_test.rego`. The test
`test_policies_behave_as_their_account_access_declares` in
`crates/policy-regorus` reads these lines as written above and fails for a
missing or wrong declaration. See
[the security model](security-model.md) and
[API policy enforcement](../admin/policy.md#access-by-applications).
