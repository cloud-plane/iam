# Spike: policies declare the relations they need

Branch `spike/grant-engine`. Throwaway code.

## Current state

All converted policies decide on `input.facts`:

- `identity/user`: list, show, create, update, delete
- `identity/resource/project`: list, show, create, update, delete
- `identity/assignment/list`
- `identity/project/user/role/grant`, `identity/token/token_restriction/create`,
  `identity/credential/{show,list}`, `identity/role/imply_rule/create`

An enforcer called without facts derives them from the roles of the token scope
(`Facts::bound`), which needs no change in a handler. Only the handlers named here load
facts for a token without a scope (user list and show, and those under
"Corner-case shapes"); elsewhere the target header is still bound as scope.
The live tree decides as `origin/main` for scoped tokens
(`live_policies_decide_as_before`). Rego tests derive facts with
`policy/test_facts_test.rego`.

Upgrade note: Keystone before the policies, an older one sends no `input.facts`.

## Effective roles per place (`policy_grants::load_facts`)

Replaces the loader of the history below and the raw-facts variant.

- `input.facts`: `system`, `domains`, `projects` (role names per place) and
  `anywhere`. Groups, implied roles, inheritance and delegation bounds come
  from the resolver of authentication; Rego relates the resource to the places.
- A scoped token keeps its roles: no queries. Without a scope the system and
  all places are asked in one provider call (`list_user_roles_on_targets`). A
  bounded chain without a scope gets nothing.
- `anywhere` counts on any resource: the token roles of a scoped token, only
  the system roles without a scope. A role on some project does not open global
  operations.
- Only a user's own OAuth2 access token is resolved without a scope.
- Data-driven: `common.permission` + `permission_data` decide user show and
  list, project list and a made up compute service (`service.authorize`).
- Proof: `test_policy_derives_the_roles_authentication_resolves` compares what
  the policy sees with the resolver (groups, inheritance, implied, domain role,
  disabled project, system, application credential with a revoked role).

Evaluation, regorus, serialize + parse + evaluate, `n` places holding roles
(a single resource has one to three), user show / project show in µs:

| input | user show | project show |
|---|---|---|
| token roles (main) | 46 | 55 |
| `has` | 12 | 13 |
| facts, 1 | 36 | 20 |
| facts, 10 | 40 | 26 |
| facts, 100 | 92 | 72 |
| facts, 1000 | 624 | 643 |

Loading, unscoped, one project (sqlite in memory, 5 groups, 10 grants, load
about 4): about 0.6 ms; a password
authentication with project scope is 0.4 to 0.5 ms.

Open: only the handlers named in this document load facts (the others get bound facts); direct action
grants have no storage; custom operator policies reading `credentials.roles`;
external OPA not measured.

## Corner-case shapes

The policies needed no new `input.facts` key, only one helper
(`grant.any_on_domain`, used by a denial message). Decisions and messages equal `main`
(`live_policies_decide_as_before`); scope-less rules are pinned in
`policy/scopeless_shapes_test.rego`.

| policy | without a scope |
|---|---|
| project role grant | system `admin`, or `manager` on the domain of the project, the role being global or of that domain |
| token restriction create | system `admin`, `manager` on the domain of the restriction, or `member` on the system for the own user |
| credential show, list | system `admin` or `reader`; owner rules need no role |
| role imply rule create | system `admin` |

Their handlers load facts. Each says where the resource sits, the rule decides
which of those roles count.

| handler | places loaded | `OpenStack-Target` below the system |
|---|---|---|
| project role grant (and `OS-INHERIT`) | project, its domain | must name one of them |
| token restriction create | domain and project of the request | must name one of them |
| credential show | project of the credential, if any | must name it |
| credential list | none for the collection rule, then the projects of each page in one lookup | refused (400), the listing cannot be narrowed |
| role imply rule create | none | refused (400), rules are global |

`api::target::enforce_placed` covers the first three; refusing a target below
the system is `require_system`. A credential without a project accepts any
target. Project *group* role grant and the other role operations are not
converted: they still get the target bound as scope.

- **A role without a place** (`member` in token restriction create) has no
  natural scope-less reading. `anywhere` keeps scoped decisions and leaves
  only a system `member`, which is of little use. The rule needs a place, or
  no role at all: a policy decision.
- Delegation checks stay on `input.credentials`
  (`delegated_project_id`), next to the facts, unchanged.

Seen on `main`, kept as is:

- The `member` rule of token restriction create does not look at the domain of
  the restriction, so it allows a foreign `domain_id` and any `role_ids`. No
  path was found that issues a token from a restriction a user picks.
- Project role grant (and revoke) do not check the domain of the user, check
  and list do.

## `OpenStack-Target` and lists: user list

The header names the parent of the target resources. It is not a scope.

| request without a scope | roles that count |
|---|---|
| `system-scope="all"`, or a global list with no target | system |
| domain target, or `domain_id` filter | that domain and system |
| project target | refused: users belong to a domain (400) |

- Scoped tokens decide as before.
- `TargetedAuth` hands the header of a scope-less access token to the handler
  instead of binding it, so holding no role on the target is for the policy.
- The handler turns a domain target into the `domain_id` filter; a different
  `domain_id` is a 400.
- `identity/user/list` sees the query the listing runs with and the facts
  (`PolicyEnforcer::enforce_with_facts`), so it can allow or refuse parameters
  or values by grants. It cannot rewrite a filter.
- Upgrade note: a cloud administrator holding `admin` only on a project loses
  global operations with a scope-less token; a system assignment is needed.

Not done: existing resources by ID (owner wins, the header may only agree);
other list operations; ADR 0049 §9 "Target of a request" still describes
binding.

## Evaluation: by ID and many places

### Existing resource by ID

`api::target::enforce_existing`, used by user show (v3, v4) and sharing
`enforce_at` with user list. The handler names where the stored resource sits
(one line); the target header may only agree, told only to an allowed caller.
System roles are always loaded next to the roles there. Resources not carrying
their owner (e.g. through a user) need one more read. v4 has no scope-less test.

### Many places

One resolver run per place did not scale, so the assignment provider got
"roles of a user on these targets". Debug build, SQLite in memory:

| projects | per place | batched | one untargeted assignment listing |
|---|---|---|---|
| 1 | 4 ms | 1.4 ms | 1 ms |
| 10 | 18 ms | 1.8 ms | 1 ms |
| 100 | 170 ms | 5 ms | 1 ms |
| 500 | 900 ms | 18 ms | 6 ms |

(Batched measured in a later run, on projects sharing one parent with an
inherited, implied role.)

- The SQL driver reads all grants of the user and their groups once and matches
  them to the targets by the rules of the effective listing (`project_targets`,
  shared with it). Projects are read once per level of the tree, so queries
  follow the depth, not the number of places
  (`test_list_roles_on_targets_does_not_query_per_target`).
- Same roles as the one-target listing:
  `test_batched_roles_match_the_listing_of_each_target`.
- Other drivers (OpenFGA) keep the trait default, one listing per target.
- With per-domain assignment drivers the service still asks the domain of each
  project to route it.
- A token restriction on a scope-less token now gets no facts.

### What a full conversion has to include

- 176 policy files read `input.credentials.roles`, 50 read
  `input.credentials.system`. The latter is empty without a scope: such a rule
  must ask `grant.system`, else it silently never matches.
- A policy not yet converted gets the header bound as scope, so system roles do
  not count for a targeted request.
- Fix of the domain role leak: a domain role implied by a domain role reaches
  the token roles (`drop_domain_specific_roles` keeps implied entries, the token
  role loses its `domain_id`). Present on `main`. The `domain_id` filter this
  branch added to `Credentials` does not catch it.

## History: earlier variants

None of what follows is in the tree, apart from the test-only data policies.
Kept for the findings and measurements.

### Question

Can a policy declare which relations on which owners matter, get booleans back,
and decide as it does today, with one evaluation?

### Built

- Each piloted policy declares constant `owners` (where the owner of the
  resource is in the input) and `permission` (relation, `from` an owner or
  `system`, or `on: token_scope`). Rules test `input.has.<name>`.
- Both enforcers answer the declaration and empty `credentials.roles`. Regorus
  reads it at load. The HTTP enforcer caches what a decision returns, retries
  once and denies if it still differs.
- The checker (`crates/core/src/policy_grants.rs`) is a stand-in: it answers
  from the roles already resolved for the token.
- 11 policies: project and user show, list, create, update, delete, and role
  assignment list.
- `crates/policy-regorus/tests/grant_equivalence.rs`: old tree against new,
  276480 cases. Needs `OLD_POLICY_DIR` with the `origin/main` policy tree.

### Findings

1. **Decisions** equal `main`, except two classes, both pinned in the test:
   project show of the own project without any role (now denied; refused at
   authentication today), and update of a stored object without a domain (now
   denied; no such objects).
2. **Ownership is not the only thing helpers check.** `tag.is_own_project` also
   refuses a delegation drifted to another project. Dropping it widened access;
   the test caught it. A real checker must apply delegation bounds itself.
3. **Update** keeps `domain_matches_domain_scope`: it covers the new object too,
   one owner field does not.
4. **`admin` is not an ownership.** It stays as `on: token_scope`.
5. **Denial messages change**: "requires `admin` role" hints are gone, they
   needed the role without the matching owner.
6. **Roles are still resolved** at authentication and used by revocation, token
   responses, token and grant issuance and `bind_target`.
7. **Tests.** 22 of 690 rego tests fail because they pass `roles`.
8. **Cost** (`cargo bench`, full enforce path, warm, idle machine, two runs):
   `user/show` 12.8 to 14.8 us (+15%), `project/show` 26.3 to 29.2 us (+11%).
   The identical, unpiloted `role/show` also reads about 10% higher for the
   second tree, so most of the difference is measurement order.

### Step 2: read relations at decision time

`policy_grants::lookup` answers `permission` without the roles of the token.

- **One target is enough.** An owner counts only if it is the token's scope,
  so there is nothing to batch across targets.
- **Nothing is read** unless a role on the token scope could answer an entry,
  e.g. not for a resource of a foreign domain.
- **It reuses `calculate_effective_roles`.** A query for the wanted relations
  alone would repeat the bounds of application credentials, trusts and token
  restrictions. So all roles on the scope are still resolved, inside keystone;
  only booleans reach the policy.
- Test `tests/integration/src/assignment/relations.rs` (sqlite): direct, group,
  inherited from domain and parent, implied, revoke after authentication.
  Password authentication only: delegated chains are not exercised.
- **Not wired into the enforcers.** They get no service state, and while
  authentication resolves roles a lookup there would only resolve them twice.

### Not covered

Grants on the resource itself, `/authz`, API tests, live OPA,
the HTTP enforcer retry. Rules allowing own records without a role (own
password, own credentials) are not in the pilot.

### Variant: grants passed as data

`crates/policy-regorus/tests/data_policy/` holds the same 11 policies asking
`common.grant` about `input.grants`, keyed by target type and ID. No
declarations, no checker.

- Decisions and denial messages equal `main` over the same cases, except the
  own-project show without a role. The harness builds `grants` from the one
  token scope.
- Inheritance, grants on several domains and a Neutron-style network share are
  covered by rego tests only.
- Full path (serialize, parse, evaluate), two runs on a machine with load 4-5:

  | Grants | `user/show` | `project/show` |
  |---|---|---|
  | roles (`main`) | 46 us | 58 us |
  | booleans (`has`) | 12 us | 13 us |
  | data, 1 | 17 us | 23 us |
  | data, 10 | 23 us | 32 us |
  | data, 100 | 90 us | 95 us |
  | data, 1000 | 750 us | 770 us |

  About 55 bytes and 0.7 us per grant.

### Rejected: raw grants, derivation in Rego

The loader sent raw grants, parent chains and the implied-role chain. About
5 to 8 µs of evaluation per grant, and a second implementation of inheritance.

### Where to split the work between IAM and Rego

Same policies, different `input.facts` and `grant.rego`; all four gave the
same answers to 17600 questions on random facts (temporary harness). `n`
grants on `n` projects, all of them asked about, which is list-like: for one
resource the loader sends only the grants on its chain. Regorus, serialize +
parse + evaluate, user show / project show in µs:

| n | raw (current) | raw, Rego indexes | keyed by target | effective per place |
|---|---|---|---|---|
| 1 | 48 / 32 | 60 / 39 | 45 / 31 | 37 / 19 |
| 10 | 94 / 92 | 124 / 94 | 87 / 68 | 55 / 24 |
| 100 | 540 / 892 | 796 / 758 | 437 / 397 | 88 / 66 |
| 1000 | 5054 / 7606 | 8676 / 8855 | 3773 / 4595 | 567 / 581 |

Indexing in Rego does not help. "Effective per place": IAM applies groups,
implied roles and inheritance and sends role names per project and domain,
plus `system` and `anywhere`; Rego only relates the resource to them. Then
`implies`, `parent_ids` and `final` leave the input, delegated and ordinary
callers look alike, and the existing resolver can produce the data. Chosen:
effective per place.
