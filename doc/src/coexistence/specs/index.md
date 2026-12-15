# Vision-step specs

**Status:** Drafts

These specs describe the steps that move OpenStack towards the
[vision](../../vision.md) under the [co-existence rules](../index.md#ground-rules).
Each one splits its work into a Keystone part, an IAM part, a library part and a
service part, and names the rule that decides each split.

They are skeletons. They record what is already decided elsewhere (ADRs in this
repository, upstream specs) and list open questions instead of making new
decisions. Specs that bind Keystone, a library or a service are meant to be
proposed to `openstack/keystone-specs` once they have enough substance
([working practices](../index.md#working-practices)).

New specs start from the [template](template.md).

| Spec                                                         | Roadmap                                         | Class      | Status         |
| ------------------------------------------------------------ | ----------------------------------------------- | ---------- | -------------- |
| [Scope-less JWT tokens](scopeless-tokens.md)                 | [Phase 2](../roadmap.md#phase-2)                | S-both     | Draft skeleton |
| [Service-side authorization resolution](service-authz.md)   | [Phase 3](../roadmap.md#phase-3)                | S-lib      | Draft skeleton |
| [Pluggable delegation](delegation.md)                        | [Track D](../roadmap.md#track-d)                | S-lib      | Draft skeleton |
| [SPIFFE for the control plane](spiffe.md)                    | [Track W](../roadmap.md#track-w), steps 1 and 2 | S-lib, I   | Draft skeleton |
| [Workload identities](workload-identity.md)                  | [Track W](../roadmap.md#track-w), steps 3 and 4 | I, S-lib   | Draft skeleton |

The class column uses the classification of the
[guidance](../index.md#classifying).
