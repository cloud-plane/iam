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

use crate::RegorusPolicyEnforcer;
use crate::loader::{SourceFile, engine_for, scan};

fn policy_dir() -> PathBuf {
    if let Ok(dir) = std::env::var("POLICY_DIR") {
        return PathBuf::from(dir);
    }
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../policy")
}

fn enforcer() -> RegorusPolicyEnforcer {
    RegorusPolicyEnforcer::new(&policy_dir()).expect("policy tree compiles")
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
        e.evaluate("identity/role/show", input(json!(["admin"]), "x"))
            .unwrap()
            .allow()
    );
    // manager: own domain role
    assert!(
        e.evaluate("identity/role/show", input(json!(["manager"]), "d"))
            .unwrap()
            .allow()
    );
    // manager of another domain
    assert!(
        !e.evaluate("identity/role/show", input(json!(["manager"]), "other"))
            .unwrap()
            .allow()
    );
    // no relevant role
    assert!(
        !e.evaluate("identity/role/show", input(json!(["member"]), "d"))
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
                    .filter(|f| !f.is_test && imported.contains(f.package.as_str())),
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
                    "can_see_other_domain_resources": r.can_see_other_domain_resources,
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

    use crate::loader::PolicySet;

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
        assert!(
            set.entrypoints["p/a"]
                .can_see_other_domain_resources
                .is_none()
        );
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
            e.evaluate("identity/trust/create", trust(stale))
                .unwrap()
                .allow()
        );
    }
    assert!(
        !e.evaluate("identity/trust/create", trust(Some(true)))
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
        e.evaluate("identity/user/delete", delete(false))
            .unwrap()
            .allow()
    );
    assert!(
        !e.evaluate("identity/user/delete", delete(true))
            .unwrap()
            .allow()
    );

    // A read is not sensitive.
    let show = json!({
        "credentials": {"roles": ["admin"], "is_admin": false, "domain_id": "x", "revocation_stale": true},
        "target": null,
        "existing": {"role": {"id": "r", "domain_id": "d"}}
    });
    assert!(e.evaluate("identity/role/show", show).unwrap().allow());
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

/// The same token, bound to a domain by `OpenStack-Target` with the live
/// roles of `admin` (which implies `reader`) on it.
fn domain_bound_admin_user() -> ValidatedSecurityContext {
    let result = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::OAuth2AccessToken)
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
                .scope(ScopeInfo::Domain(
                    openstack_keystone_core_types::resource::DomainRef {
                        id: "d".into(),
                        name: "d".into(),
                        enabled: true,
                    },
                ))
                .roles(vec![
                    openstack_keystone_core_types::role::RoleRefBuilder::default()
                        .id("r-admin")
                        .name("admin")
                        .build()
                        .unwrap(),
                    openstack_keystone_core_types::role::RoleRefBuilder::default()
                        .id("r-reader")
                        .name("reader")
                        .build()
                        .unwrap(),
                ])
                .build()
                .unwrap(),
        )
        .build()
        .unwrap();
    ValidatedSecurityContext::test_new(SecurityContext::try_from(result).unwrap())
}

/// A user's own `openstack:api` token must not reach what only ownership
/// protects (ADR 0049 section 9).
#[tokio::test]
async fn test_user_access_token_is_denied_on_own_resources() {
    let e = enforcer();
    let token = unscoped_user(AuthenticationContext::OAuth2AccessToken);
    let password = unscoped_user(AuthenticationContext::Password);
    let own_user = json!({"id": "user-1", "user": {"id": "user-1", "domain_id": "d"}});
    let own_credential = json!({"credential": {"user_id": "user-1"}});
    let cases = [
        (
            "identity/trust/create",
            json!({"trust": {"trustor_user_id": "user-1", "project_id": "p"}}),
            None,
        ),
        (
            "identity/user/passkey/register/start",
            own_user.clone(),
            None,
        ),
        ("identity/user/passkey/register/finish", own_user, None),
        (
            "identity/credential/show",
            json!(null),
            Some(own_credential.clone()),
        ),
        ("identity/credential/list", own_credential, None),
        (
            "identity/os_ec2/read_credential",
            json!({"user_id": "user-1"}),
            None,
        ),
    ];
    for (name, target, existing) in cases {
        // Control: the targets are the ones ownership allows.
        let res = e
            .enforce(name, &password, target.clone(), existing.clone())
            .await;
        assert!(res.is_ok(), "{name} must allow the owner: {res:?}");
        let res = e.enforce(name, &token, target, existing).await;
        assert!(
            matches!(res, Err(PolicyError::Forbidden(_))),
            "{name} allowed a user access token: {res:?}"
        );
    }
}

/// Over every policy, with resources owned by the caller, only the
/// discovery reads are open to a user's own `openstack:api` token.
#[tokio::test]
async fn test_user_access_token_reaches_only_discovery_reads() {
    let e = enforcer();
    let token = unscoped_user(AuthenticationContext::OAuth2AccessToken);
    let own = json!({
        "id": "user-1",
        "user_id": "user-1",
        "user": {"id": "user-1", "domain_id": "d"},
        "credential": {"user_id": "user-1"},
        "trust": {"trustor_user_id": "user-1", "project_id": "p"},
    });
    let mut allowed = Vec::new();
    for f in scan(&policy_dir()).unwrap() {
        if f.is_test || !f.is_entrypoint {
            continue;
        }
        // `enforce` takes a `&'static str`.
        let name: &'static str = f.package.replace('.', "/").leak();
        if e.enforce(name, &token, own.clone(), Some(own.clone()))
            .await
            .is_ok()
        {
            allowed.push(name);
        }
    }
    allowed.sort_unstable();
    assert_eq!(
        allowed,
        [
            "identity/auth/catalog/show",
            "identity/auth/domain/list",
            "identity/auth/project/list",
            "identity/delegatable_service/list",
            "identity/region/list",
            "identity/region/show",
        ]
    );
}

/// Bound to a target, the token gains only the reviewed reads, even when its
/// live role on the target is `admin`.
#[tokio::test]
async fn test_bound_user_access_token_reaches_only_reviewed_reads() {
    let e = enforcer();
    let token = domain_bound_admin_user();
    let own = json!({
        "id": "user-1",
        "user_id": "user-1",
        "domain_id": "d",
        "user": {"id": "user-1", "domain_id": "d"},
        "project": {"id": "p", "domain_id": "d"},
        "credential": {"user_id": "user-1"},
        "trust": {"trustor_user_id": "user-1", "project_id": "p"},
    });
    let mut allowed = Vec::new();
    for f in scan(&policy_dir()).unwrap() {
        if f.is_test || !f.is_entrypoint {
            continue;
        }
        let name: &'static str = f.package.replace('.', "/").leak();
        if e.enforce(name, &token, own.clone(), Some(own.clone()))
            .await
            .is_ok()
        {
            allowed.push(name);
        }
    }
    allowed.sort_unstable();
    assert_eq!(
        allowed,
        [
            "identity/auth/catalog/show",
            "identity/auth/domain/list",
            "identity/auth/project/list",
            "identity/delegatable_service/list",
            "identity/region/list",
            "identity/region/show",
            "identity/resource/project/list",
            "identity/resource/project/show",
        ]
    );
}
