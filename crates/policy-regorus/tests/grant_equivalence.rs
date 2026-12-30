// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.
//
// SPDX-License-Identifier: Apache-2.0
//! SPIKE: the policies rewritten to `input.facts` against the `origin/main`
//! rules (extracted to `OLD_POLICY_DIR`).
//!
//! Ignored by default, as they need the old tree:
//! `OLD_POLICY_DIR=<dir> cargo test -p openstack-keystone-policy-regorus
//! --test grant_equivalence -- --ignored`

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use eyre::{OptionExt, Result};
use serde_json::{Value, json};

use openstack_keystone_core::policy::Violation;
use openstack_keystone_policy_regorus::RegorusPolicyEnforcer;

const ROLES: [&str; 4] = ["admin", "manager", "member", "reader"];

fn credentials() -> Vec<Value> {
    let scopes = [
        json!({}),
        json!({"system": "all"}),
        json!({"domain_id": "d1"}),
        json!({"domain_id": "d2"}),
        json!({"project_id": "p1", "project_domain_id": "d1"}),
        json!({"project_id": "p2", "project_domain_id": "d2"}),
    ];
    let chains = [
        json!({"auth_type": "password", "is_delegated": false}),
        json!({"auth_type": "application_credential", "is_delegated": true, "delegated_project_id": "p1"}),
        json!({"auth_type": "trust", "is_delegated": true, "delegated_project_id": "p2"}),
        json!({"auth_type": "service_grant", "is_delegated": true, "delegated_project_id": "p1"}),
        json!({"auth_type": "oauth2_access_token", "is_delegated": false, "oauth2_scopes": []}),
        json!({"auth_type": "oauth2_access_token", "is_delegated": false, "oauth2_scopes": ["openstack:account"]}),
    ];
    let mut out = Vec::new();
    for mask in 0..(1u8 << ROLES.len()) {
        let roles: Vec<&str> = ROLES
            .iter()
            .enumerate()
            .filter(|(i, _)| mask & (1 << i) != 0)
            .map(|(_, r)| *r)
            .collect();
        for scope in &scopes {
            for chain in &chains {
                for is_admin in [false, true] {
                    for stale in [false, true] {
                        let mut c = json!({"user_id": "u1", "is_admin": is_admin,
                            "revocation_stale": stale, "roles": roles,
                            "system": null, "domain_id": null, "project_id": null});
                        for part in [scope, chain] {
                            if let (Some(c), Some(part)) = (c.as_object_mut(), part.as_object()) {
                                c.extend(part.clone());
                            }
                        }
                        out.push(c);
                    }
                }
            }
        }
    }
    out
}

/// `(target, existing)` pairs of the policy.
fn resources(policy: &str) -> Vec<(Value, Value)> {
    let domains = [json!("d1"), json!("d2"), Value::Null];
    let mut out = Vec::new();
    if policy == "identity/assignment/list" {
        // Each query filter absent, or present with each value.
        let filters = [
            ("domain_id", vec![json!("d1"), json!("d2"), Value::Null]),
            (
                "scope.domain.id",
                vec![json!("d1"), json!("d2"), Value::Null],
            ),
            ("scope.project.id", vec![json!("p1"), Value::Null]),
        ];
        let mut queries = vec![serde_json::Map::new()];
        for (key, values) in filters {
            for q in queries.clone() {
                for v in &values {
                    let mut q = q.clone();
                    q.insert(key.to_string(), v.clone());
                    queries.push(q);
                }
            }
        }
        return queries
            .into_iter()
            .map(|q| (json!({"assignment": q}), Value::Null))
            .collect();
    }
    match policy {
        "identity/project/user/role/grant" => {
            for project in &domains {
                for role in &domains {
                    for name in ["admin", "manager", "member", "other"] {
                        out.push((
                            json!({"user": {"id": "u2", "domain_id": "d2"},
                                "project": {"id": "p1", "domain_id": project},
                                "role": {"domain_id": role, "name": name}}),
                            Value::Null,
                        ));
                    }
                }
            }
            return out;
        }
        "identity/token/token_restriction/create" => {
            for d in &domains {
                for user in [json!("u1"), json!("u2"), Value::Null] {
                    out.push((
                        json!({"restriction": {"domain_id": d, "user_id": user}}),
                        Value::Null,
                    ));
                }
            }
            return out;
        }
        "identity/credential/show" => {
            for user in ["u1", "u2"] {
                for project in [json!("p1"), json!("p2"), Value::Null] {
                    out.push((
                        Value::Null,
                        json!({"credential": {"user_id": user, "project_id": project}}),
                    ));
                }
            }
            return out;
        }
        "identity/credential/list" => {
            return [json!("u1"), json!("u2"), Value::Null]
                .into_iter()
                .map(|user| (json!({"credential": {"user_id": user}}), Value::Null))
                .collect();
        }
        "identity/role/imply_rule/create" => {
            return vec![(json!({"role_imply_rule": {}}), Value::Null)];
        }
        _ => {}
    }
    for d in &domains {
        match policy {
            "identity/resource/project/list" | "identity/resource/project/create" => {
                out.push((json!({"project": {"domain_id": d}}), Value::Null))
            }
            "identity/resource/project/show" | "identity/resource/project/delete" => {
                for id in ["p1", "p2"] {
                    out.push((Value::Null, json!({"project": {"id": id, "domain_id": d}})));
                }
            }
            "identity/resource/project/update" => {
                for id in ["p1", "p2"] {
                    for new in &domains {
                        out.push((
                            json!({"project": {"domain_id": new}}),
                            json!({"project": {"id": id, "domain_id": d}}),
                        ));
                    }
                }
            }
            "identity/user/update" => {
                for id in ["u1", "u2"] {
                    for new in &domains {
                        out.push((
                            json!({"user": {"domain_id": new}}),
                            json!({"user": {"id": id, "domain_id": d}}),
                        ));
                    }
                }
            }
            "identity/user/list" | "identity/user/create" => {
                out.push((json!({"user": {"domain_id": d}}), Value::Null))
            }
            _ => {
                for id in ["u1", "u2"] {
                    out.push((
                        json!({"user": {}}),
                        json!({"user": {"id": id, "domain_id": d}}),
                    ));
                }
            }
        }
    }
    out
}

/// Policies converted in the live tree only.
const FACTS_ONLY: [&str; 5] = [
    "identity/project/user/role/grant",
    "identity/token/token_restriction/create",
    "identity/credential/show",
    "identity/credential/list",
    "identity/role/imply_rule/create",
];

fn messages(v: Option<Vec<Violation>>) -> BTreeSet<String> {
    v.unwrap_or_default().into_iter().map(|v| v.msg).collect()
}

/// What the data-passing variant gets instead of roles: the roles effective
/// on each place, here the one of the token scope.
fn facts(c: &Value) -> Value {
    let roles = &c["roles"];
    let on = |key: &str| {
        let mut places = serde_json::Map::new();
        if let Some(id) = c[key].as_str() {
            places.insert(id.to_string(), roles.clone());
        }
        places
    };
    let system = match c["system"].as_str() {
        Some("all") => roles.clone(),
        _ => json!([]),
    };
    json!({"system": system, "domains": on("domain_id"), "projects": on("project_id"),
        "anywhere": roles})
}

/// Copy the policies of `from` over `to`.
fn overlay(from: &Path, to: &Path) -> Result<()> {
    std::fs::create_dir_all(to)?;
    for entry in std::fs::read_dir(from)? {
        let entry = entry?;
        let target = to.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            overlay(&entry.path(), &target)?;
        } else {
            std::fs::copy(entry.path(), target)?;
        }
    }
    Ok(())
}

#[test]
#[ignore = "needs OLD_POLICY_DIR with the origin/main policy tree"]
fn live_policies_decide_as_before() -> Result<()> {
    let new_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../policy");
    compare(&new_dir, &FACTS_ONLY)
}

#[test]
#[ignore = "needs OLD_POLICY_DIR with the origin/main policy tree"]
fn data_policies_decide_as_before() -> Result<()> {
    let dir = tempfile::tempdir()?;
    overlay(&PathBuf::from(std::env::var("OLD_POLICY_DIR")?), dir.path())?;
    overlay(
        &PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/data_policy"),
        dir.path(),
    )?;
    compare(dir.path(), &[])
}

fn compare(new_dir: &Path, extra: &[&str]) -> Result<()> {
    let old_dir = PathBuf::from(std::env::var("OLD_POLICY_DIR")?);
    let old = RegorusPolicyEnforcer::new(&old_dir)?;
    let new = RegorusPolicyEnforcer::new(new_dir)?;
    let creds = credentials();
    let mut decisions = BTreeMap::new();
    let mut message_diffs = BTreeMap::new();
    let mut total = 0usize;
    let policies = ["resource/project", "user"]
        .iter()
        .flat_map(|r| {
            ["show", "list", "create", "update", "delete"].map(|op| format!("identity/{r}/{op}"))
        })
        .chain(["identity/assignment/list".to_string()])
        .chain(extra.iter().map(|p| p.to_string()));
    for policy in policies {
        for c in &creds {
            let mut new_creds = c.clone();
            new_creds
                .as_object_mut()
                .ok_or_eyre("object")?
                .remove("roles");
            for (target, existing) in resources(&policy) {
                total += 1;
                let a = old.evaluate(
                    &policy,
                    json!({"credentials": c, "target": target, "existing": existing}),
                )?;
                let input = json!({"credentials": new_creds, "facts": facts(c),
                    "target": target, "existing": existing});
                let b = new.evaluate(&policy, input)?;
                let case = || format!("creds={c} target={target} existing={existing}");
                // Expected: a stored object without a domain (none exists) is
                // no longer updated on the word of the request alone.
                let ownerless = policy.ends_with("/update")
                    && ["project", "user"].iter().any(|kind| {
                        existing[kind].is_object() && existing[kind]["domain_id"].is_null()
                    });
                if a.allow != b.allow && !(ownerless && a.allow) {
                    decisions
                        .entry((policy.clone(), a.allow, c["roles"] == json!([])))
                        .or_insert((0usize, case()))
                        .0 += 1;
                }
                let (am, bm) = (messages(a.violations), messages(b.violations));
                if am != bm {
                    message_diffs
                        .entry(policy.clone())
                        .or_insert((0usize, format!("old={am:?} new={bm:?} {}", case())))
                        .0 += 1;
                }
            }
        }
    }
    eprintln!("cases per tree: {total}");
    for (k, (n, ex)) in &message_diffs {
        eprintln!("MESSAGES {k}: {n}\n    {ex}");
    }
    for ((p, old_allow, no_roles), (n, ex)) in &decisions {
        eprintln!("DECISION {p} old={old_allow} no_roles={no_roles}: {n}\n    {ex}");
    }
    // The one intended difference: without any role the own-project rule no
    // longer allows. A scoped token without roles is refused at
    // authentication, so no request reaches it today.
    decisions.remove(&("identity/resource/project/show".to_string(), true, true));
    assert!(decisions.is_empty(), "decisions differ");
    Ok(())
}
