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
//! Tests running against the real `policy/` tree of the repository.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde_json::json;

use openstack_keystone_core::auth::ValidatedSecurityContext;
use openstack_keystone_core::policy::{PolicyEnforcer, PolicyError};
use openstack_keystone_core_types::auth::{
    AuthenticationContext, AuthenticationResultBuilder, AuthzInfoBuilder, IdentityInfo,
    PrincipalInfo, ScopeInfo, SecurityContext, UserIdentityInfoBuilder,
};
use openstack_keystone_core_types::resource::DomainRef;
use openstack_keystone_core_types::role::RoleRefBuilder;

use crate::RegorusPolicyEnforcer;
use crate::loader::{SourceFile, engine_for, scan};

mod backend;
mod privilege_guards;
mod scopeless_matrix;

fn policy_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("POLICY_DIR") {
        return PathBuf::from(dir);
    }
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policy")
}

fn enforcer() -> RegorusPolicyEnforcer {
    RegorusPolicyEnforcer::new(&policy_dir()).expect("policy tree compiles")
}

/// The input a handler would send for a token bound to the scope in
/// `credentials`: the roles of the scope, held where the scope is.
fn with_facts(mut input: serde_json::Value) -> serde_json::Value {
    let creds = input["credentials"].clone();
    let roles = creds["roles"].clone();
    let roles = if roles.is_array() { roles } else { json!([]) };
    let place = |key: &str| match creds[key].as_str() {
        Some(id) => json!({ id: roles.clone() }),
        None => json!({}),
    };
    input["facts"] = json!({
        "systems": place("system"),
        "domains": place("domain_id"),
        "projects": place("project_id"),
        "anywhere": roles.clone(),
        "global": roles,
    });
    input
}

#[test]
fn test_all_entrypoints_compile() {
    let e = enforcer();
    assert!(e.len() >= 180, "only {} entrypoints loaded", e.len());
    assert!(e.contains("identity/role/show"));
    // `identity.user.delete` was part of the cyclic evaluation error when
    // everything was loaded into a single engine.
    assert!(e.contains("identity/user/delete"));
}

#[test]
fn test_role_show_decisions() {
    let e = enforcer();
    let input = |roles: serde_json::Value, domain: &str| {
        json!({
            "credentials": {"roles": roles, "is_admin": false, "domain_id": domain},
            "target": null,
            "existing": {"role": {"id": "r", "domain_id": "d"}}
        })
    };
    // admin: always
    assert!(
        e.evaluate(
            "identity/role/show",
            with_facts(input(json!(["admin"]), "x"))
        )
        .unwrap()
        .allow()
    );
    // manager: own domain role
    assert!(
        e.evaluate(
            "identity/role/show",
            with_facts(input(json!(["manager"]), "d"))
        )
        .unwrap()
        .allow()
    );
    // manager of another domain
    assert!(
        !e.evaluate(
            "identity/role/show",
            with_facts(input(json!(["manager"]), "other"))
        )
        .unwrap()
        .allow()
    );
    // no relevant role
    assert!(
        !e.evaluate(
            "identity/role/show",
            with_facts(input(json!(["member"]), "d"))
        )
        .unwrap()
        .allow()
    );
}

/// The production path (`evaluate_json`, from the serialized input) must
/// decide exactly as the value based path.
#[test]
fn test_evaluate_json_matches_evaluate() {
    let e = enforcer();
    for (roles, domain) in [
        (json!(["admin"]), "x"),
        (json!(["manager"]), "d"),
        (json!(["manager"]), "other"),
        (json!(["member"]), "d"),
    ] {
        let input = json!({
            "credentials": {"roles": roles, "is_admin": false, "domain_id": domain},
            "target": null,
            "existing": {"role": {"id": "r", "domain_id": "d"}}
        });
        let by_value = e.evaluate("identity/role/show", input.clone()).unwrap();
        let by_json = e
            .evaluate_json("identity/role/show", &input.to_string())
            .unwrap();
        assert_eq!(by_value.allow(), by_json.allow(), "{input}");
        // The production path skips `violation` for an allow.
        if !by_value.allow() {
            assert_eq!(
                format!("{:?}", by_value.violations),
                format!("{:?}", by_json.violations),
                "{input}"
            );
        } else {
            assert!(by_json.violations.is_none(), "{input}");
        }
    }
}

#[test]
fn test_violations_are_returned() {
    let e = enforcer();
    let res = e
        .evaluate(
            "identity/user/delete",
            json!({
                "credentials": {"roles": ["member"], "is_admin": false, "domain_id": "d"},
                "target": null,
                "existing": {"user": {"id": "u", "domain_id": "d"}}
            }),
        )
        .unwrap();
    assert!(!res.allow());
    assert!(
        res.violations.as_ref().is_some_and(|v| !v.is_empty()),
        "{res:?}"
    );
}

#[test]
fn test_unknown_policy() {
    assert!(matches!(
        enforcer().evaluate("identity/nope/show", json!({})),
        Err(PolicyError::IO(_))
    ));
}

#[test]
fn test_reload_keeps_working() {
    let e = enforcer();
    let before = e.len();
    e.reload().unwrap();
    assert_eq!(before, e.len());
}

#[tokio::test]
async fn test_health_check() {
    use openstack_keystone_core::policy::PolicyEnforcer;
    enforcer().health_check().await.unwrap();
}

/// Run every `test_*` rule of the `*_test.rego` files (the suite `opa test
/// policy` runs in CI) with regorus. This is the parity check against OPA:
/// the suite is the specification of the policies.
#[test]
fn test_rego_test_suites_pass() {
    let files: Vec<SourceFile> = scan(&policy_dir()).unwrap();
    let helpers: Vec<&SourceFile> = files
        .iter()
        .filter(|f| !f.is_test && !f.is_entrypoint)
        .collect();
    let mut by_package: BTreeMap<&str, Vec<&SourceFile>> = BTreeMap::new();
    for f in files.iter().filter(|f| f.is_test) {
        by_package.entry(f.package.as_str()).or_default().push(f);
    }

    let (mut passed, mut failed) = (0usize, Vec::new());
    for (package, tests) in by_package {
        // The test files live in their own `test_*` package and import the
        // policy under test: add the modules of the imported packages.
        let sources: Vec<String> = tests
            .iter()
            .map(|t| std::fs::read_to_string(&t.path).unwrap())
            .collect();
        let imported: BTreeSet<&str> = sources
            .iter()
            .flat_map(|s| s.lines())
            .filter_map(|l| l.strip_prefix("import data."))
            .map(|i| i.split_whitespace().next().unwrap_or_default())
            .collect();
        let mut seen = BTreeSet::new();
        let modules: Vec<&SourceFile> = helpers
            .iter()
            .copied()
            .chain(
                files
                    .iter()
                    .filter(|f| imported.contains(f.package.as_str())),
            )
            .chain(tests.iter().copied())
            .filter(|f| seen.insert(f.path.clone()))
            .collect();
        let mut engine = engine_for(package, modules.into_iter()).unwrap();
        for src in &sources {
            for name in src.lines().filter_map(|l| {
                l.strip_prefix("test_")
                    .map(|r| r.split(|c: char| !c.is_alphanumeric() && c != '_').next())
                    .map(|r| format!("test_{}", r.unwrap_or_default()))
            }) {
                match engine.eval_rule(format!("data.{package}.{name}")) {
                    Ok(regorus::Value::Bool(true)) => passed += 1,
                    other => failed.push(format!("data.{package}.{name}: {other:?}")),
                }
            }
        }
    }
    eprintln!("rego tests: {passed} passed, {} failed", failed.len());
    for f in failed.iter() {
        eprintln!("FAILED {f}");
    }
    assert!(passed > 0);
    assert!(failed.is_empty(), "{} rego tests failed", failed.len());
    assert!(passed >= 567, "only {passed} rego tests passed");
}

/// Helper of `tools/policy-diff.py`: evaluate the cases of `POLICY_DIFF_CASES`
/// and write the decisions (`null` on an evaluation error) to
/// `POLICY_DIFF_OUT`.
#[test]
#[ignore = "driven by tools/policy-diff.py"]
fn dump_decisions() {
    let (Ok(cases), Ok(out)) = (
        std::env::var("POLICY_DIFF_CASES"),
        std::env::var("POLICY_DIFF_OUT"),
    ) else {
        return;
    };
    let cases: Vec<serde_json::Value> =
        serde_json::from_str(&std::fs::read_to_string(cases).unwrap()).unwrap();
    let e = enforcer();
    let res: Vec<serde_json::Value> = cases
        .iter()
        .map(|c| {
            let name = c["package"].as_str().unwrap().replace('.', "/");
            match e.evaluate(&name, c["input"].clone()) {
                Ok(r) => json!({
                    "allow": r.allow,
                    "violation": r.violations,
                    "filters": r.filters,
                }),
                Err(err) => {
                    eprintln!("ERROR {name}: {err:?}");
                    serde_json::Value::Null
                }
            }
        })
        .collect();
    std::fs::write(out, serde_json::to_string(&res).unwrap()).unwrap();
}

mod loader {
    use std::fs;

    use std::collections::BTreeSet;

    use crate::loader::{PolicySet, referenced, scan};

    const ALLOW: &str = "package p.a\n\ndefault allow := false\n\nallow if input.x\n";

    fn write(dir: &std::path::Path, name: &str, body: &str) {
        fs::write(dir.join(name), body).unwrap();
    }

    #[test]
    fn test_declared_optional_rule_is_loaded() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "a.rego",
            &format!("{ALLOW}\nviolation contains {{\"msg\": \"no\"}} if not input.x\n"),
        );
        let set = PolicySet::load(dir.path()).unwrap();
        assert!(set.entrypoints["p/a"].violation.is_some());
        assert!(set.entrypoints["p/a"].filters.is_none());
    }

    #[test]
    fn test_absent_optional_rule_is_fine() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "a.rego", ALLOW);
        assert!(PolicySet::load(dir.path()).unwrap().contains("p/a"));
    }

    #[test]
    fn test_entrypoint_detection_ignores_comments_and_accepts_braces() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "helper.rego",
            "package h # trailing\n\n# allow lists everything\nfoo := 1\n",
        );
        write(dir.path(), "a.rego", "package p.a\n\nallow := input.x\n");
        let set = PolicySet::load(dir.path()).unwrap();
        assert_eq!(set.len(), 1);
        assert!(set.contains("p/a"));
    }

    #[test]
    fn test_only_referenced_helpers_are_compiled() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            "a.rego",
            "package p.a\n\nimport data.h.imported\n\ndefault allow := false\n\n\
             allow if {\n    imported.yes\n    data.h.qualified.yes\n}\n",
        );
        write(
            dir.path(),
            "imported.rego",
            "package h.imported\n\nimport data.h.transitive\n\nyes if transitive.yes\n",
        );
        write(
            dir.path(),
            "transitive.rego",
            "package h.transitive\n\nyes := true\n",
        );
        write(
            dir.path(),
            "qualified.rego",
            "package h.qualified\n\nyes := true\n",
        );
        write(
            dir.path(),
            "unused.rego",
            "package h.unused\n\nno := true\n",
        );

        let files = scan(dir.path()).unwrap();
        let used: BTreeSet<&str> = referenced("p.a", &files)
            .iter()
            .map(|f| f.package.as_str())
            .collect();
        assert_eq!(
            used,
            BTreeSet::from(["h.imported", "h.qualified", "h.transitive", "p.a"])
        );

        let set = PolicySet::load(dir.path()).unwrap();
        let allow = set.entrypoints["p/a"]
            .allow
            .eval_with_input(regorus::Value::new_object())
            .unwrap();
        assert_eq!(allow, regorus::Value::Bool(true));
    }

    #[cfg(unix)]
    #[test]
    fn test_symlinks_and_hidden_entries_are_not_duplicated() {
        let dir = tempfile::tempdir().unwrap();
        let ts = dir.path().join("..2026_ts");
        fs::create_dir(&ts).unwrap();
        write(&ts, "a.rego", ALLOW);
        std::os::unix::fs::symlink("..2026_ts", dir.path().join("..data")).unwrap();
        std::os::unix::fs::symlink("..data/a.rego", dir.path().join("a.rego")).unwrap();
        // A loop must not hang the scan.
        std::os::unix::fs::symlink(".", dir.path().join("loop")).unwrap();
        let set = PolicySet::load(dir.path()).unwrap();
        assert_eq!(set.len(), 1);
    }
}

/// A request whose token depends on a stale revocation stream is denied for
/// the sensitive actions (ADR 0045 section 9) and unaffected otherwise.
#[test]
fn test_stale_revocation_denies_sensitive_actions() {
    let e = enforcer();
    let trust = |stale: Option<bool>| {
        let mut credentials = json!({"roles": ["member"], "user_id": "u1"});
        if let Some(stale) = stale {
            credentials["revocation_stale"] = json!(stale);
        }
        json!({"credentials": credentials, "target": {"trust": {"trustor_user_id": "u1"}}})
    };
    // No flag (a token of this authority) and an explicit false.
    for stale in [None, Some(false)] {
        assert!(
            e.evaluate("identity/trust/create", with_facts(trust(stale)))
                .unwrap()
                .allow()
        );
    }
    assert!(
        !e.evaluate("identity/trust/create", with_facts(trust(Some(true))))
            .unwrap()
            .allow()
    );

    // Even an admin cannot delete a user on stale revocation state.
    let delete = |stale: bool| {
        json!({
            "credentials": {"roles": ["admin"], "is_admin": true, "revocation_stale": stale},
            "target": null,
            "existing": {"user": {"id": "u", "domain_id": "d"}}
        })
    };
    assert!(
        e.evaluate("identity/user/delete", with_facts(delete(false)))
            .unwrap()
            .allow()
    );
    assert!(
        !e.evaluate("identity/user/delete", with_facts(delete(true)))
            .unwrap()
            .allow()
    );

    // A read is not sensitive.
    let show = json!({
        "credentials": {"roles": ["admin"], "is_admin": false, "domain_id": "x", "revocation_stale": true},
        "target": null,
        "existing": {"role": {"id": "r", "domain_id": "d"}}
    });
    assert!(
        e.evaluate("identity/role/show", with_facts(show))
            .unwrap()
            .allow()
    );
}

/// An unscoped, role-free context of `user-1`.
fn unscoped_user(context: AuthenticationContext) -> ValidatedSecurityContext {
    let result = AuthenticationResultBuilder::default()
        .context(context)
        .principal(PrincipalInfo {
            identity: IdentityInfo::User(
                UserIdentityInfoBuilder::default()
                    .user_id("user-1")
                    .build()
                    .unwrap(),
            ),
        })
        .authorization(
            AuthzInfoBuilder::default()
                .scope(ScopeInfo::Unscoped)
                .build()
                .unwrap(),
        )
        .build()
        .unwrap();
    ValidatedSecurityContext::test_new(SecurityContext::try_from(result).unwrap())
}

/// The same user with live roles on `scope`, as a token bound by
/// `OpenStack-Target` has them.
fn bound_user(
    context: AuthenticationContext,
    scope: ScopeInfo,
    roles: &[&str],
) -> ValidatedSecurityContext {
    let result = AuthenticationResultBuilder::default()
        .context(context)
        .principal(PrincipalInfo {
            identity: IdentityInfo::User(
                UserIdentityInfoBuilder::default()
                    .user_id("user-1")
                    .build()
                    .unwrap(),
            ),
        })
        .authorization(
            AuthzInfoBuilder::default()
                .scope(scope)
                .roles(
                    roles
                        .iter()
                        .map(|name| {
                            RoleRefBuilder::default()
                                .id(format!("r-{name}"))
                                .name(*name)
                                .build()
                                .unwrap()
                        })
                        .collect::<Vec<_>>(),
                )
                .build()
                .unwrap(),
        )
        .build()
        .unwrap();
    ValidatedSecurityContext::test_new(SecurityContext::try_from(result).unwrap())
}

fn app(scopes: &[&str]) -> AuthenticationContext {
    AuthenticationContext::OAuth2AccessToken {
        scopes: scopes.iter().map(ToString::to_string).collect(),
    }
}

/// The policies allowed to any of `contexts`, on resources the caller owns.
async fn allowed_policies(contexts: &[ValidatedSecurityContext]) -> BTreeSet<&'static str> {
    let e = enforcer();
    let input = json!({
        "id": "user-1",
        "user_id": "user-1",
        "domain_id": "d",
        "user": {"id": "user-1", "domain_id": "d"},
        "project": {"id": "p", "domain_id": "d"},
        "credential": {"user_id": "user-1"},
        "trust": {"trustor_user_id": "user-1", "project_id": "p"},
        "application_credential": {"user_id": "user-1"},
        "api_key": {"domain_id": "d"},
        "oauth2_client": {"domain_id": "d", "confidential": true},
        "service_grant": {"grantor_user_id": "user-1", "domain_id": "d"},
        "identity_link": {"domain_id": "d", "is_system": false},
        "identity_provider": {"domain_id": "d"},
        "mapping": {"domain_id": "d"},
        "instance": {"domain_id": "d"},
        "invitation": {"domain_id": "d"},
    });
    // The same request without an owner reaches the rules that default it.
    let mut unowned = input.clone();
    unowned["credential"] = json!({});
    let mut allowed = BTreeSet::new();
    for f in scan(&policy_dir()).unwrap() {
        if f.is_test || !f.is_entrypoint {
            continue;
        }
        // `enforce` takes a `&'static str`.
        let name: &'static str = f.package.replace('.', "/").leak();
        for token in contexts {
            for target in [&input, &unowned] {
                if e.enforce(name, token, target.clone(), Some(input.clone()))
                    .await
                    .is_ok()
                {
                    allowed.insert(name);
                }
            }
        }
    }
    allowed
}

/// The caller as owner without roles, and with each role the policies name.
fn owner_and_role_holders(context: AuthenticationContext) -> Vec<ValidatedSecurityContext> {
    let domain = || {
        ScopeInfo::Domain(DomainRef {
            id: "d".into(),
            name: "d".into(),
            enabled: true,
        })
    };
    let mut holders = vec![
        unscoped_user(context.clone()),
        bound_user(
            context.clone(),
            ScopeInfo::System("all".into()),
            &["admin", "reader"],
        ),
    ];
    for roles in [
        &["admin", "reader"][..],
        &["manager"],
        &["member"],
        &["reader"],
        &["scim_provisioner"],
        &["service"],
    ] {
        holders.push(bound_user(context.clone(), domain(), roles));
    }
    holders
}

/// Every policy declares in its package `METADATA`, as `custom.operation`,
/// whether it is a `read` or a `write`. A service acting under a delegation
/// reaches reads only (ADR 0036 section 8.1), so every `allow` rule of a `write`
/// requires `service_delegation.write_access`, and names it as a violation.
/// Checked on the source: a sample
/// request would not reach every rule.
#[test]
fn test_write_policies_refuse_service_delegation_in_every_rule() {
    const CONDITION: &str = "\tservice_delegation.write_access";
    const REFUSAL: &str =
        "violation contains service_delegation.refusal if service_delegation.delegated_service";
    let mut wrong = Vec::new();
    for f in scan(&policy_dir()).unwrap() {
        if f.is_test || !f.is_entrypoint {
            continue;
        }
        let source = std::fs::read_to_string(&f.path).unwrap();
        let operation = source
            .lines()
            .take_while(|line| !line.starts_with("package "))
            .skip_while(|line| *line != "# custom:")
            .find_map(|line| line.strip_prefix("#   operation: "));
        let write = match operation {
            Some("read") => false,
            Some("write") => true,
            _ => {
                wrong.push(format!("{}: no `operation`", f.package));
                continue;
            }
        };
        if write && !source.lines().any(|line| line == REFUSAL) {
            wrong.push(format!("{}: refusal gives no reason", f.package));
        }
        let mut lines = source.lines();
        while let Some(line) = lines.next() {
            if write && line.starts_with("default allow ") && line != "default allow := false" {
                wrong.push(format!("{}: unguarded `{line}`", f.package));
            }
            if !line.starts_with("allow ") {
                continue;
            }
            // Only the block form can be checked.
            let guarded = line == "allow if {"
                && lines
                    .by_ref()
                    .take_while(|l| *l != "}")
                    .any(|l| l == CONDITION);
            if write && !guarded {
                wrong.push(format!("{}: unguarded `{line}`", f.package));
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// What each policy declares in its package `METADATA` as
/// `custom.account_access`: whether an application needs `openstack:account`
/// (`required`), needs it for some inputs (`conditional`) or not (`open`).
fn declared_account_access() -> BTreeMap<String, Option<String>> {
    scan(&policy_dir())
        .unwrap()
        .into_iter()
        .filter(|f| !f.is_test && f.is_entrypoint)
        .map(|f| {
            let source = std::fs::read_to_string(&f.path).unwrap();
            let class = source
                .lines()
                .take_while(|line| !line.starts_with("package "))
                .skip_while(|line| *line != "# custom:")
                .find_map(|line| line.strip_prefix("#   account_access: "))
                .map(str::to_string);
            (f.package.replace('.', "/"), class)
        })
        .collect()
}

/// Every policy declares whether an application needs `openstack:account`, and
/// behaves as it declares. A new policy fails here until it is classified:
/// `open` only if it neither reveals a secret nor changes who can act as the
/// user later.
#[tokio::test]
async fn test_policies_behave_as_their_account_access_declares() {
    let declared = declared_account_access();
    let unclassified: Vec<_> = declared
        .iter()
        .filter(|(_, class)| !matches!(class.as_deref(), Some("required" | "conditional" | "open")))
        .collect();
    assert!(unclassified.is_empty(), "unclassified: {unclassified:?}");

    let user = allowed_policies(&owner_and_role_holders(AuthenticationContext::Password)).await;
    let without = allowed_policies(&owner_and_role_holders(app(&["openstack:api"]))).await;
    let with = allowed_policies(&owner_and_role_holders(app(&[
        "openstack:api",
        "openstack:account",
    ])))
    .await;

    // With the scope an application reaches what the user reaches, except
    // what asks for a role on any resource: a token bound with
    // `OpenStack-Target` counts only its system roles there.
    assert!(with.is_subset(&user), "{:?}", with.difference(&user));
    // Without it, it is refused exactly what is declared as not open.
    let refused: Vec<&str> = with.difference(&without).copied().collect();
    let protected: Vec<&str> = declared
        .iter()
        .filter(|(_, class)| class.as_deref() != Some("open"))
        .map(|(name, _)| name.as_str())
        .collect();
    assert_eq!(refused, protected);
}

/// A handler that passes no facts still gets a decision for a scoped
/// token: they are derived from the roles of its scope.
#[tokio::test]
async fn test_scoped_token_decides_on_facts_of_its_scope() {
    use openstack_keystone_core::policy::PolicyEnforcer;
    let e = enforcer();
    let manager = bound_user(
        AuthenticationContext::Password,
        ScopeInfo::Domain(DomainRef {
            id: "d".into(),
            name: "d".into(),
            enabled: true,
        }),
        &["manager"],
    );
    let allowed = async |domain: &str| {
        e.enforce(
            "identity/user/create",
            &manager,
            json!({"user": {"domain_id": domain}}),
            None,
        )
        .await
        .is_ok()
    };
    assert!(allowed("d").await);
    assert!(!allowed("other").await);
}

/// The roles of the token grant nothing by themselves: without `input.facts`
/// the subject holds no role.
#[test]
fn test_roles_of_the_token_grant_nothing_without_facts() {
    let input = json!({"credentials": {"roles": ["admin"]}});
    let e = enforcer();
    assert!(
        !e.evaluate("identity/role/show", input.clone())
            .unwrap()
            .allow()
    );
    assert!(
        e.evaluate("identity/role/show", with_facts(input))
            .unwrap()
            .allow()
    );
}

/// Policies decide on `input.facts` (`common.grant`), not on the roles of the
/// token. A rule reading `input.credentials.roles` or `.system` matches nothing
/// for a token without a scope, and a rule written as an exception to one fails
/// open there.
#[test]
fn test_policies_do_not_read_the_roles_of_the_token() {
    let reading: Vec<String> = scan(&policy_dir())
        .unwrap()
        .into_iter()
        .filter(|f| !f.is_test)
        .filter(|f| {
            let source = std::fs::read_to_string(&f.path).unwrap();
            ["input.credentials.roles", "input.credentials.system"]
                .iter()
                .any(|needle| {
                    source.match_indices(needle).any(|(at, _)| {
                        !source[at + needle.len()..]
                            .starts_with(|c: char| c.is_alphanumeric() || c == '_')
                    })
                })
        })
        .map(|f| f.path.to_string_lossy().into_owned())
        .collect();
    assert!(
        reading.is_empty(),
        "decide on `input.facts` through `common.grant`: {reading:?}"
    );
}

/// Every policy of the tree decides as the one of `OLD_POLICY_DIR` (the
/// policies of `main`, `tools/policy-equivalence.sh` extracts them) for tokens
/// with a scope: the same `allow` and the same violations, over every
/// credential and resource shape below. What changed on purpose is listed in
/// `INTENDED`.
#[test]
#[ignore = "needs OLD_POLICY_DIR with the policy tree to compare with"]
fn test_decisions_equal_those_of_the_old_tree() {
    use std::collections::BTreeMap;

    // Policies whose answer changed on purpose, and why.
    // A member may make a restriction for themselves only in their own domain.
    // A domain manager changes roles of their domain, not global ones.
    const INTENDED: &[&str] = &[
        "identity/role/delete",
        "identity/role/update",
        "identity/token/token_restriction/create",
    ];

    let old_dir = std::env::var("OLD_POLICY_DIR").expect("OLD_POLICY_DIR");
    let old = RegorusPolicyEnforcer::new(Path::new(&old_dir)).unwrap();
    let new = enforcer();

    let role_sets: [&[&str]; 9] = [
        &["admin"],
        &["manager"],
        &["member"],
        &["reader"],
        &["service"],
        &["scim_provisioner"],
        &["admin", "reader"],
        &["manager", "reader"],
        &["member", "reader"],
    ];
    // (scope, key of the scope, extra credentials)
    let mut credentials: Vec<serde_json::Value> = Vec::new();
    let auths = [
        ("password", false),
        ("application_credential", true),
        ("service_grant", true),
    ];
    for (auth, delegated) in auths {
        let base = |extra: serde_json::Value| {
            let mut c = json!({
                "is_admin": false, "user_id": "u1", "user_domain_id": "d", "auth_type": auth,
                "is_delegated": delegated,
            });
            if delegated {
                c["delegated_project_id"] = json!("p");
            }
            for (k, v) in extra.as_object().unwrap() {
                c[k] = v.clone();
            }
            c
        };
        credentials.push(base(json!({"roles": []})));
        for roles in role_sets {
            credentials.push(base(json!({"roles": roles, "system": "all"})));
            credentials.push(base(
                json!({"roles": roles, "domain_id": "d", "system": null}),
            ));
            credentials.push(base(json!({
                "roles": roles, "project_id": "p", "project_domain_id": "d", "system": null,
            })));
            // Scope in a domain other than the one of the user.
            credentials.push(base(
                json!({"roles": roles, "domain_id": "other", "system": null}),
            ));
            credentials.push(base(json!({
                "roles": roles, "project_id": "p", "project_domain_id": "other", "system": null,
            })));
        }
    }
    credentials.push(json!({"is_admin": true, "roles": [], "user_id": "u1",
        "auth_type": "password", "is_delegated": false}));

    let mut resources: Vec<serde_json::Value> = Vec::new();
    for domain in [json!("d"), json!("other"), json!(null)] {
        for owner in ["u1", "u2"] {
            for project in ["p"] {
                resources.push(json!({
                    "id": owner, "user_id": owner, "domain_id": domain,
                    "user": {"id": owner, "domain_id": domain},
                    "group": {"id": "g", "domain_id": domain},
                    "project": {"id": project, "domain_id": domain},
                    "domain": {"id": domain},
                    "role": {"id": "r", "name": "member", "domain_id": domain},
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
                }));
            }
        }
    }

    let names = new.policy_names();
    let mut differ: BTreeMap<String, Vec<String>> = BTreeMap::new();
    let mut compared = 0usize;
    for name in names.iter().filter(|n| old.contains(n)) {
        for creds in &credentials {
            for res in &resources {
                // Where the handler puts the resource: the new one in `target`
                // (create, grant, list, update), the stored one in `existing`
                // (show, delete, revoke, update).
                let null = serde_json::Value::Null;
                let in_target = (res.clone(), null.clone());
                let in_existing = (null.clone(), res.clone());
                let in_both = (res.clone(), res.clone());
                let placements: Vec<&(serde_json::Value, serde_json::Value)> =
                    match name.rsplit('/').next().unwrap_or_default() {
                        "create" | "list" | "grant" | "add" => vec![&in_target],
                        "show" | "delete" | "check" | "revoke" | "remove" => vec![&in_existing],
                        "update" => vec![&in_both],
                        _ => vec![&in_target, &in_existing, &in_both],
                    };
                for (target, existing) in placements.into_iter().cloned() {
                    // The old tree reads the credentials, the new one the facts.
                    let input = with_facts(
                        json!({"credentials": creds, "target": target, "existing": existing}),
                    );
                    let (Ok(a), Ok(b)) =
                        (old.evaluate(name, input.clone()), new.evaluate(name, input))
                    else {
                        continue;
                    };
                    compared += 1;
                    let set = |r: &openstack_keystone_core::policy::PolicyEvaluationResult| {
                        r.violations
                            .iter()
                            .flatten()
                            .map(|v| format!("{:?}: {}", v.field, v.msg))
                            .collect::<std::collections::BTreeSet<_>>()
                    };
                    let (va, vb) = (set(&a), set(&b));
                    // Violations are only read for a denial.
                    let same = a.allow() == b.allow() && (a.allow() || va == vb);
                    if !same {
                        let entry = differ.entry(name.clone()).or_default();
                        if entry.len() < 3 {
                            entry.push(format!(
                                "old {} {:?} / new {} {:?} for {} on domain {}",
                                a.allow(),
                                va,
                                b.allow(),
                                vb,
                                creds,
                                res["domain_id"],
                            ));
                        }
                    }
                }
            }
        }
    }
    eprintln!("compared {compared} decisions in {} policies", names.len());
    let unexpected: Vec<_> = differ
        .iter()
        .filter(|(name, _)| !INTENDED.contains(&name.as_str()))
        .collect();
    assert!(
        unexpected.is_empty(),
        "{} policies differ:\n{}",
        unexpected.len(),
        unexpected
            .iter()
            .map(|(n, d)| format!("{n}\n  {}", d.join("\n  ")))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

/// The files that still match the resource against the scope of the token
/// (`input.credentials.domain_id`, `.project_id`, `.project_domain_id`), and how
/// often. For a token without a scope these are null, so such a rule never
/// matches and fails closed, but the place of a resource belongs in the facts
/// (`grant.domain(role, id)`). A file may not read more than listed and a new
/// file may not read them; convert a file, then lower its number.
const SCOPE_READS: &[(&str, usize)] = &[
    ("api_key/common.rego", 2),
    ("assignment/common.rego", 28),
    ("auth_plugin/identity_link/create.rego", 2),
    ("auth_plugin/identity_link/delete.rego", 2),
    ("credential/common.rego", 1),
    ("credential/show.rego", 1),
    ("federation/common.rego", 4),
    ("identity/user/list.rego", 1),
    ("identity/user/update.rego", 1),
    ("identity_domain.rego", 7),
    ("identity_role.rego", 2),
    ("invitation/common.rego", 2),
    ("limit/list.rego", 2),
    ("limit/model.rego", 2),
    ("limit/show.rego", 6),
    ("mapping/common.rego", 2),
    ("oauth2/client/common.rego", 2),
    ("oauth2/revocation/create.rego", 2),
    ("oauth2/session/list.rego", 2),
    ("oauth2/session/show.rego", 2),
    ("oauth2/settings/common.rego", 2),
    ("registered_limit/list.rego", 2),
    ("registered_limit/show.rego", 2),
    ("resource/domain/show.rego", 1),
    ("resource/project/tag/common.rego", 3),
    ("scim_realm/disable.rego", 1),
    ("scim_realm/purge.rego", 1),
    ("service_grant/common.rego", 3),
    ("token/common.rego", 2),
    ("trust/common.rego", 1),
];

#[test]
fn test_policies_do_not_read_the_scope_of_the_token_more() {
    let policy_dir = policy_dir();
    let needles = [
        "input.credentials.domain_id",
        "input.credentials.project_id",
        "input.credentials.project_domain_id",
    ];
    let mut more = Vec::new();
    for f in scan(&policy_dir)
        .unwrap()
        .into_iter()
        .filter(|f| !f.is_test)
    {
        let source = std::fs::read_to_string(&f.path).unwrap();
        let count: usize = needles
            .iter()
            .map(|needle| {
                source
                    .match_indices(needle)
                    .filter(|(at, _)| {
                        !source[at + needle.len()..]
                            .starts_with(|c: char| c.is_alphanumeric() || c == '_')
                    })
                    .count()
            })
            .sum();
        let name = f
            .path
            .strip_prefix(&policy_dir)
            .unwrap_or(&f.path)
            .to_string_lossy()
            .into_owned();
        let allowed = SCOPE_READS
            .iter()
            .find(|(p, _)| *p == name)
            .map_or(0, |(_, n)| *n);
        if count > allowed {
            more.push(format!("{name}: {count} > {allowed}"));
        }
    }
    assert!(
        more.is_empty(),
        "ask the facts through `common.grant`, not the scope of the token: {more:?}"
    );
}

/// A passkey signs in as its owner, so only the user itself or an admin may
/// register one, never on stale revocation state. The handlers pass the
/// stored user itself as the `target`.
#[test]
fn test_passkey_register_callers() {
    let e = enforcer();
    for policy in [
        "identity/user/passkey/register/start",
        "identity/user/passkey/register/finish",
    ] {
        let allowed = |role: &str, user_id: &str, stale: bool| {
            let input = with_facts(json!({
                "credentials": {
                    "roles": [role], "is_admin": false, "domain_id": "d",
                    "user_id": user_id, "revocation_stale": stale
                },
                "target": {"id": "u1", "name": "u", "domain_id": "d", "enabled": true},
                "existing": null
            }));
            e.evaluate(policy, input).unwrap().allow()
        };
        assert!(allowed("admin", "other", false), "{policy}: admin refused");
        assert!(allowed("member", "u1", false), "{policy}: self refused");
        assert!(
            !allowed("manager", "mgr", false),
            "{policy}: domain manager may sign in as another user"
        );
        assert!(!allowed("admin", "other", true), "{policy}: stale admin");
        assert!(!allowed("member", "u1", true), "{policy}: stale self");
    }
}

/// A manager of a domain hands out the global roles and the roles of that
/// domain there, with roles read for the domain alone. A role of another
/// domain, or a domain the manager holds nothing on, is refused.
#[test]
fn test_domain_manager_assigns_roles_from_roles_on_the_domain() {
    let e = enforcer();
    let facts = json!({"systems": {}, "domains": {"d1": ["manager"]}, "projects": {},
        "anywhere": [], "global": []});
    let decide = |domain: &str, role_domain: serde_json::Value| {
        let input = json!({
            "credentials": {},
            "facts": facts,
            "target": {
                "domain": {"id": domain},
                "user": {"id": "u", "domain_id": domain},
                "role": {"id": "r", "name": "member", "domain_id": role_domain},
            },
            "existing": null,
        });
        e.evaluate("identity/domain/user/role/grant", input)
            .unwrap()
            .allow()
    };
    assert!(decide("d1", serde_json::Value::Null));
    assert!(decide("d1", json!("d1")));
    assert!(!decide("d1", json!("d2")));
    assert!(!decide("d2", serde_json::Value::Null));
}
