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
//! What a user's own access token without a scope reaches, compared with a
//! scoped token of the same roles, for every policy a request is decided by.
//! The result is kept in `scopeless_matrix.txt`; rewrite it after an intended
//! change with `UPDATE_SCOPELESS_MATRIX=1`.
//!
//! This is a model of the handlers, not a run of them. A handler calling
//! `enforce_at`, `enforce_placed`, `enforce_existing` or
//! `authorize_membership` is taken to name the project and domain of the
//! resource; any other binds `OpenStack-Target` as the scope.

use std::collections::BTreeSet;
use std::fmt::Write;
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use openstack_keystone_core::auth::ValidatedSecurityContext;
use openstack_keystone_core::policy::Credentials;
use openstack_keystone_core::policy_grants::Facts;
use openstack_keystone_core_types::auth::{AuthenticationContext, ScopeInfo};
use openstack_keystone_core_types::resource::{DomainRef, ProjectRef};

use super::{app, bound_user, enforcer, unscoped_user};

const HEADER: &str = "\
# What a scope-less access token reaches compared with a scoped token of the
# same roles, on resources of project `p` in domain `d`.
# Written by `scopeless_matrix.rs`, do not edit.
#
# handler: `placed` names where the resource sits, `bound` binds the header as
# the scope.
# cell: without / with `OpenStack-Target` (project `p` for the member, domain
# `d` for the manager, the system for the reader).
#   ok    what the scoped token reaches
#   lost  nothing, the scoped token reaches something
#   part  less than the scoped token
#   MORE  something the scoped token does not reach
#   -     nothing for either
";

struct Persona {
    name: &'static str,
    roles: &'static [&'static str],
    scope: fn() -> ScopeInfo,
}

fn domain() -> DomainRef {
    DomainRef {
        id: "d".into(),
        name: "d".into(),
        enabled: true,
    }
}

const PERSONAS: [Persona; 3] = [
    Persona {
        name: "member",
        roles: &["member", "reader"],
        scope: || ScopeInfo::Project {
            project: ProjectRef {
                id: "p".into(),
                name: "p".into(),
                domain_id: "d".into(),
                enabled: true,
                ..Default::default()
            },
            project_domain: domain(),
        },
    },
    Persona {
        name: "manager",
        roles: &["manager", "member", "reader"],
        scope: || ScopeInfo::Domain(domain()),
    },
    Persona {
        name: "reader",
        roles: &["reader"],
        scope: || ScopeInfo::System("all".into()),
    },
];

/// The roles of `persona` where a resource of project `p` in domain `d` sits,
/// read without a scope.
fn placed_facts(persona: &Persona) -> Value {
    let held = |id: &str| json!({ id: persona.roles });
    let mut facts = json!({
        "systems": {}, "domains": {}, "projects": {}, "anywhere": [], "global": [],
    });
    match (persona.scope)() {
        ScopeInfo::Project { .. } => facts["projects"] = held("p"),
        ScopeInfo::Domain(_) => facts["domains"] = held("d"),
        _ => {
            facts["systems"] = held("all");
            facts["anywhere"] = json!(persona.roles);
            facts["global"] = json!(persona.roles);
        }
    }
    facts
}

/// A resource of `owner` sitting in `domain` and `project`, under every key a
/// handler may send it as.
pub(super) fn resource(owner: &str, domain: &str, project: &str) -> Value {
    json!({
        "id": owner, "user_id": owner, "domain_id": domain, "project_id": project,
        "user": {"id": owner, "domain_id": domain},
        "group": {"id": "g", "domain_id": domain},
        "project": {"id": project, "domain_id": domain},
        "domain": {"id": domain},
        "role": {"id": "r", "name": "member", "domain_id": null},
        "credential": {"user_id": owner, "project_id": project},
        "trust": {"trustor_user_id": owner, "project_id": project},
        "application_credential": {"user_id": owner},
        "api_key": {"domain_id": domain},
        "oauth2_client": {"domain_id": domain, "confidential": true},
        "service_grant": {"grantor_user_id": owner, "domain_id": domain},
        "identity_link": {"domain_id": domain, "is_system": false},
        "identity_provider": {"domain_id": domain},
        "mapping": {"domain_id": domain},
        "instance": {"domain_id": domain},
        "invitation": {"domain_id": domain},
        "restriction": {"domain_id": domain, "user_id": owner},
        "assignment": {"domain_id": domain},
        "scim_realm": {"domain_id": domain},
        "oauth2_session": {"domain_id": domain},
        "settings": {"domain_id": domain},
        "identity_provider_id": "idp",
    })
}

/// The inputs a handler of `policy` may send: the resource of the caller or of
/// another user, placed by the verb of the policy.
fn inputs(policy: &str) -> Vec<(Value, Value)> {
    inputs_of(
        policy,
        ["user-1", "user-2"].map(|owner| resource(owner, "d", "p")),
    )
}

/// The inputs a handler of `policy` may send for the given `resources`.
pub(super) fn inputs_of(
    policy: &str,
    resources: impl IntoIterator<Item = Value>,
) -> Vec<(Value, Value)> {
    resources
        .into_iter()
        .flat_map(|resource| {
            let in_target = (resource.clone(), Value::Null);
            let in_existing = (Value::Null, resource.clone());
            let in_both = (resource.clone(), resource);
            // A membership is added between a stored group and user.
            if policy == "identity/group/user/add" {
                return vec![in_existing];
            }
            match policy.rsplit('/').next().unwrap_or_default() {
                "create" | "list" | "grant" | "add" => vec![in_target],
                "show" | "delete" | "check" | "revoke" | "remove" => vec![in_existing],
                "update" => vec![in_both],
                _ => vec![in_target, in_existing, in_both],
            }
        })
        .collect()
}

fn sources(dir: &Path, found: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("source dir") {
        let path = entry.expect("entry").path();
        if path.is_dir() {
            sources(&path, found);
        } else if path.extension().is_some_and(|e| e == "rs") && !path.ends_with("tests.rs") {
            found.push(path);
        }
    }
}

/// The policies some handler enforces naming where the resource sits.
fn placed_policies() -> BTreeSet<String> {
    let mut files = Vec::new();
    sources(
        &Path::new(env!("CARGO_MANIFEST_DIR")).join("../keystone/src"),
        &mut files,
    );
    let mut placed = BTreeSet::new();
    for file in files {
        let source = std::fs::read_to_string(&file).expect("source");
        let code = source.split("\n#[cfg(test)]").next().unwrap_or_default();
        for call in [
            "enforce_at(",
            "enforce_placed(",
            "enforce_existing(",
            "authorize_membership(",
        ] {
            for after in code.split(call).skip(1) {
                let arguments = after.split(';').next().unwrap_or_default();
                if let Some(name) = arguments.split('"').nth(1)
                    && name.contains('/')
                {
                    placed.insert(name.to_string());
                }
            }
        }
    }
    placed
}

fn cell(scoped: &BTreeSet<usize>, scopeless: &BTreeSet<usize>) -> &'static str {
    if !scopeless.is_subset(scoped) {
        "MORE"
    } else if scoped.is_empty() {
        "-"
    } else if scopeless == scoped {
        "ok"
    } else if scopeless.is_empty() {
        "lost"
    } else {
        "part"
    }
}

fn matrix() -> String {
    let e = enforcer();
    let placed = placed_policies();
    let token = || app(&["openstack:api", "openstack:account"]);
    let credentials =
        |ctx: &ValidatedSecurityContext| Credentials::try_from(ctx).expect("credentials");

    let mut names: Vec<String> = e
        .policy_names()
        .into_iter()
        // Only other services query these.
        .filter(|name| !name.starts_with("operation/"))
        .collect();
    names.sort();
    for name in &placed {
        assert!(names.contains(name), "no policy {name}");
    }

    let mut rows = String::new();
    for name in &names {
        let is_placed = placed.contains(name);
        let allowed = |creds: &Credentials, facts: &Value| -> BTreeSet<usize> {
            inputs(name)
                .into_iter()
                .enumerate()
                .filter(|(_, (target, existing))| {
                    let input = json!({"credentials": creds, "facts": facts,
                        "target": target, "existing": existing});
                    e.evaluate(name, input).expect("decision").allow()
                })
                .map(|(at, _)| at)
                .collect()
        };
        let with_scope = |context: AuthenticationContext, persona: &Persona| {
            let creds = credentials(&bound_user(context, (persona.scope)(), persona.roles));
            let facts = serde_json::to_value(Facts::bound(&creds)).expect("facts");
            allowed(&creds, &facts)
        };

        let kind = if is_placed { "placed" } else { "bound" };
        write!(rows, "{name:<58} {kind:<6}").expect("write");
        for persona in &PERSONAS {
            let scoped = with_scope(AuthenticationContext::Password, persona);
            let unbound = credentials(&unscoped_user(token()));
            let (without, with) = if is_placed {
                let facts = placed_facts(persona);
                let reached = allowed(&unbound, &facts);
                (reached.clone(), reached)
            } else {
                let facts = serde_json::to_value(Facts::bound(&unbound)).expect("facts");
                (allowed(&unbound, &facts), with_scope(token(), persona))
            };
            let both = format!("{}/{}", cell(&scoped, &without), cell(&scoped, &with));
            write!(rows, "  {} {both:<9}", persona.name).expect("write");
        }
        rows.truncate(rows.trim_end().len());
        rows.push('\n');
    }
    format!("{HEADER}{rows}")
}

#[test]
fn test_scopeless_token_matrix() {
    let kept = Path::new(env!("CARGO_MANIFEST_DIR")).join("scopeless_matrix.txt");
    let actual = matrix();
    if std::env::var_os("UPDATE_SCOPELESS_MATRIX").is_some() {
        std::fs::write(&kept, &actual).expect("write matrix");
    }
    let expected = std::fs::read_to_string(&kept).unwrap_or_default();
    let differ: Vec<String> = actual
        .lines()
        .filter(|line| !expected.lines().any(|other| other == *line))
        .map(|line| format!("now  {line}"))
        .chain(
            expected
                .lines()
                .filter(|line| !actual.lines().any(|other| other == *line))
                .map(|line| format!("was  {line}")),
        )
        .collect();
    assert!(
        differ.is_empty(),
        "scope-less tokens reach something else, see the module documentation:\n{}",
        differ.join("\n")
    );
}
