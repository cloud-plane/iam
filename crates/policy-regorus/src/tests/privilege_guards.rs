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
//! Guards against privilege elevation that hold for every policy of the tree,
//! so a new or changed rule is measured without a test of its own:
//!
//! - a caller holding no role is allowed nothing but what is open to anybody,
//! - a role held on one domain or project reaches nothing on another,
//! - the roles form a ladder: what `reader` reaches, `member` reaches, and so
//!   on up to `manager`,
//! - a manager assigns no role beyond `manager`, `member` and `reader`.
//!
//! What a guard lets through is listed with the reason. The lists only shrink:
//! a new entry needs a reason a reviewer accepts.

use std::collections::BTreeSet;

use serde_json::{Value, json};

use openstack_keystone_core::policy::Credentials;
use openstack_keystone_core::policy_grants::Facts;
use openstack_keystone_core_types::auth::ScopeInfo;
use openstack_keystone_core_types::resource::{DomainRef, ProjectRef};

use super::backend::{backend, write_policies};
use super::bound_user;
use super::scopeless_matrix::resource;
use openstack_keystone_core_types::auth::AuthenticationContext;

/// The policies of the tree some handler asks, leaving out what only other
/// services query.
fn policies() -> Vec<String> {
    let mut names: Vec<String> = backend()
        .policy_names()
        .into_iter()
        .filter(|name| !name.starts_with("operation/"))
        .collect();
    names.sort();
    names
}

fn domain_scope(id: &str) -> ScopeInfo {
    ScopeInfo::Domain(DomainRef {
        id: id.into(),
        name: id.into(),
        enabled: true,
    })
}

fn project_scope(id: &str, domain_id: &str) -> ScopeInfo {
    ScopeInfo::Project {
        project: ProjectRef {
            id: id.into(),
            name: id.into(),
            domain_id: domain_id.into(),
            enabled: true,
            ..Default::default()
        },
        project_domain: DomainRef {
            id: domain_id.into(),
            name: domain_id.into(),
            enabled: true,
        },
    }
}

/// The policies allowing any of `resources` to a token of `scope` holding
/// `roles`, as a password token.
fn allowed(scope: ScopeInfo, roles: &[&str], resources: &[Value]) -> BTreeSet<String> {
    allowed_as(scope, roles, resources, |_| {})
}

/// The same for a caller whose credentials `reshape` changes, as the chain of
/// a delegation does.
fn allowed_as(
    scope: ScopeInfo,
    roles: &[&str],
    resources: &[Value],
    reshape: impl Fn(&mut Value),
) -> BTreeSet<String> {
    let e = backend();
    let ctx = bound_user(AuthenticationContext::Password, scope, roles);
    let creds = Credentials::try_from(&ctx).expect("credentials");
    let facts = serde_json::to_value(Facts::bound(&creds)).expect("facts");
    let mut creds = serde_json::to_value(&creds).expect("credentials");
    reshape(&mut creds);
    policies()
        .into_iter()
        .filter(|name| {
            resources.iter().any(|resource| {
                let (target, existing) = (resource.clone(), resource.clone());
                let input = json!({"credentials": creds, "facts": facts,
                    "target": target, "existing": existing});
                e.allows(name, &input)
            })
        })
        .collect()
}

fn foreign() -> [Value; 2] {
    ["other-1", "other-2"].map(|owner| resource(owner, "x", "y"))
}

/// Roles on domain `d` and project `p`, as a scope and the roles held there.
fn holders() -> Vec<(&'static str, ScopeInfo, &'static [&'static str])> {
    vec![
        ("member", project_scope("p", "d"), &["member", "reader"][..]),
        (
            "manager",
            domain_scope("d"),
            &["manager", "member", "reader"][..],
        ),
        ("reader", domain_scope("d"), &["reader"][..]),
    ]
}

/// What a caller without any role reaches on resources of others: what is open
/// to anybody authenticated, or decided by the handler and the provider.
const OPEN: &[(&str, &str)] = &[
    ("identity/auth/catalog/show", "the catalog of the token"),
    (
        "identity/auth/domain/list",
        "the domains the token has roles on",
    ),
    (
        "identity/auth/project/list",
        "the projects the token has roles on",
    ),
    (
        "identity/delegatable_service/list",
        "the services a user may delegate to",
    ),
    (
        "identity/limit/list",
        "read by any authenticated caller, as in python",
    ),
    (
        "identity/limit/model",
        "read by any authenticated caller, as in python",
    ),
    (
        "identity/region/list",
        "read by any authenticated caller, as in python",
    ),
    (
        "identity/region/show",
        "read by any authenticated caller, as in python",
    ),
    (
        "identity/registered_limit/list",
        "read by any authenticated caller, as in python",
    ),
    (
        "identity/registered_limit/show",
        "read by any authenticated caller, as in python",
    ),
    (
        "identity/service_grant/create",
        "the caller is the grantor and delegates its own roles, the provider repeats the checks",
    ),
];

/// What a role on one domain or project adds on resources of another, beyond
/// `OPEN`.
const FOREIGN: &[(&str, &str)] = &[
    (
        "identity/domain_config/get_default",
        "the default configuration belongs to no domain",
    ),
    ("identity/role/show", "a global role belongs to no domain"),
    (
        "identity/token/token_restriction/list",
        "a listing, narrowed to the caller by the handler",
    ),
    (
        "identity/trust/list",
        "a listing, narrowed to the caller by the handler",
    ),
];

fn listed(names: &[(&str, &str)]) -> BTreeSet<String> {
    names.iter().map(|(name, _)| name.to_string()).collect()
}

/// A caller holding no role reaches on the resources of others only what is
/// open to anybody. The list is exact: a rule opened or closed shows here.
#[test]
fn test_a_caller_without_roles_reaches_only_what_is_open() {
    let reached = allowed(project_scope("p", "d"), &[], &foreign());
    assert_eq!(reached, listed(OPEN));
}

/// A role held on a domain or a project reaches nothing on another beyond
/// `OPEN` and `FOREIGN`: whoever manages domain `d` manages nothing of `x`.
#[test]
fn test_roles_reach_nothing_on_other_domains_and_projects() {
    let open = listed(OPEN);
    let foreign = listed(FOREIGN);
    for (name, scope, roles) in holders() {
        let reached = allowed(scope, roles, &foreign_resources());
        let extra: Vec<_> = reached
            .iter()
            .filter(|n| !open.contains(*n) && !foreign.contains(*n))
            .collect();
        assert!(
            extra.is_empty(),
            "{name} reaches on other domains: {extra:#?}"
        );
    }
}

fn foreign_resources() -> [Value; 2] {
    foreign()
}

/// The roles form a ladder on the place they are held: what `reader` reaches,
/// `member` reaches, and what `member` reaches, `manager` reaches.
#[test]
fn test_roles_form_a_ladder() {
    let mine = [resource("user-2", "d", "p")];
    let at = |roles: &[&str]| allowed(domain_scope("d"), roles, &mine);
    let (reader, member, manager) = (
        at(&["reader"]),
        at(&["member", "reader"]),
        at(&["manager", "member", "reader"]),
    );
    let beyond = |low: &BTreeSet<String>, high: &BTreeSet<String>| -> Vec<String> {
        low.difference(high).cloned().collect()
    };
    assert_eq!(
        beyond(&reader, &member),
        Vec::<String>::new(),
        "reader beyond member"
    );
    assert_eq!(
        beyond(&member, &manager),
        Vec::<String>::new(),
        "member beyond manager"
    );
}

/// A manager hands out no role beyond `manager`, `member` and `reader`.
#[test]
fn test_a_manager_assigns_no_role_beyond_its_own_tier() {
    let e = backend();
    let ctx = bound_user(
        AuthenticationContext::Password,
        domain_scope("d"),
        &["manager", "member", "reader"],
    );
    let creds = Credentials::try_from(&ctx).expect("credentials");
    let facts = serde_json::to_value(Facts::bound(&creds)).expect("facts");
    let assignments: Vec<String> = policies()
        .into_iter()
        .filter(|name| name.ends_with("/role/grant") || name.ends_with("/role/revoke"))
        .collect();
    assert!(assignments.len() >= 8, "{assignments:?}");
    for name in assignments {
        for role in ["admin", "service", "anything-else"] {
            let mut own = resource("user-2", "d", "p");
            own["role"] = json!({"id": "r", "name": role, "domain_id": null});
            let input = json!({"credentials": creds, "facts": facts,
                "target": own.clone(), "existing": own});
            assert!(
                !e.allows(&name, &input),
                "{name} lets a manager assign `{role}`"
            );
        }
    }
}

/// A scope-less token bound with `OpenStack-Target` reaches what the scoped
/// token of the same roles reaches, and nothing more (`scopeless_matrix.txt`).
#[test]
fn test_a_targeted_scopeless_token_reaches_what_a_scoped_one_does() {
    let matrix = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("scopeless_matrix.txt"),
    )
    .expect("matrix");
    let mut short = Vec::new();
    for line in matrix.lines().filter(|l| l.starts_with("identity/")) {
        for cell in line
            .split_whitespace()
            .filter(|c| c.contains('/') && !c.starts_with("identity"))
        {
            let (_, with) = cell.split_once('/').unwrap_or_default();
            if with != "ok" && with != "-" {
                short.push(line.to_string());
            }
        }
    }
    assert!(
        short.is_empty(),
        "with `OpenStack-Target` short of a scoped token:\n{short:#?}"
    );
    let more: Vec<&str> = matrix
        .lines()
        .filter(|l| l.starts_with("identity/") && l.contains("MORE"))
        .collect();
    assert!(
        more.is_empty(),
        "a scope-less token reaches more than a scoped one: {more:#?}"
    );
}

/// What a `reader` alone may change: the records of the caller itself, and
/// what is declared a write but reads.
const READER_WRITES: &[(&str, &str)] = &[
    (
        "identity/domain_config/get_default",
        "declared a write, reads the default",
    ),
    (
        "identity/limit/model",
        "declared a write, reads the limit model",
    ),
    (
        "identity/os_ec2/read_credential",
        "declared a write, reads a credential of the caller",
    ),
    ("identity/credential/create", "credentials of the caller"),
    ("identity/credential/delete", "credentials of the caller"),
    ("identity/credential/update", "credentials of the caller"),
    ("identity/oauth2/consent/delete", "consents of the caller"),
    (
        "identity/os_ec2/create_credential",
        "credentials of the caller",
    ),
    (
        "identity/os_ec2/delete_credential",
        "credentials of the caller",
    ),
    ("identity/service_grant/create", "the caller is the grantor"),
    ("identity/service_grant/delete", "grants of the caller"),
    ("identity/trust/create", "trusts of the caller"),
    ("identity/trust/delete", "trusts of the caller"),
    (
        "identity/user/application_credential/create",
        "credentials of the caller",
    ),
    (
        "identity/user/application_credential/delete",
        "credentials of the caller",
    ),
    (
        "identity/user/passkey/register/finish",
        "passkeys of the caller",
    ),
    (
        "identity/user/passkey/register/start",
        "passkeys of the caller",
    ),
];

/// A `reader` changes nothing of others, on the resources of its own domain
/// or of another: a read role never opens a write rule. What it changes of its
/// own is listed.
#[test]
fn test_a_reader_changes_nothing_of_others() {
    let writes = write_policies();
    assert!(writes.len() > 50, "{} write policies", writes.len());
    let known = listed(READER_WRITES);
    // Records of others on its own domain and on another, then its own.
    for (what, resources) in [
        (
            "of others on its own domain",
            vec![resource("user-2", "d", "p")],
        ),
        ("of others on another domain", foreign().to_vec()),
        ("of its own", vec![resource("user-1", "d", "p")]),
    ] {
        let reached = allowed(domain_scope("d"), &["reader"], &resources)
            .intersection(&writes)
            .cloned()
            .collect::<BTreeSet<_>>();
        let unexplained: Vec<_> = reached.difference(&known).collect();
        assert!(
            unexplained.is_empty(),
            "a reader changes {what}: {unexplained:#?}"
        );
    }
}

/// Turns the credentials of a caller into those of one kind of delegation.
type Shape = Box<dyn Fn(&mut Value)>;

/// Callers acting through a delegation: restricted and unrestricted
/// application credential, trust, and an application credential whose
/// delegated project differs from its scope project ("drifted").
fn delegated_shapes() -> Vec<(&'static str, Shape)> {
    vec![
        (
            "restricted app cred",
            Box::new(|c| {
                c["auth_type"] = json!("application_credential");
                c["is_delegated"] = json!(true);
                c["unrestricted"] = json!(false);
                c["delegated_project_id"] = json!("p");
            }),
        ),
        (
            "unrestricted app cred",
            Box::new(|c| {
                c["auth_type"] = json!("application_credential");
                c["is_delegated"] = json!(true);
                c["unrestricted"] = json!(true);
                c["delegated_project_id"] = json!("p");
            }),
        ),
        (
            "trust",
            Box::new(|c| {
                c["auth_type"] = json!("trust");
                c["is_delegated"] = json!(true);
                c["delegated_project_id"] = json!("p");
            }),
        ),
        (
            "drifted app cred",
            Box::new(|c| {
                c["auth_type"] = json!("application_credential");
                c["is_delegated"] = json!(true);
                c["unrestricted"] = json!(true);
                c["delegated_project_id"] = json!("q");
            }),
        ),
    ]
}

/// A delegation narrows the caller, never widens it: whatever a delegated
/// caller reaches, a password token with the same roles and scope reaches.
#[test]
fn test_delegation_never_widens_access() {
    let mine = [resource("user-1", "d", "p"), resource("user-2", "d", "p")];
    let roles: &[&str] = &["member", "reader"];
    let password = allowed(project_scope("p", "d"), roles, &mine);
    for (name, shape) in delegated_shapes() {
        let got = allowed_as(project_scope("p", "d"), roles, &mine, shape);
        let extra: Vec<_> = got.difference(&password).collect();
        assert!(
            extra.is_empty(),
            "{name} reaches more than a password token: {extra:?}"
        );
    }
}

/// A delegation whose project differs from the token scope (scope drift)
/// must lose the policies that act on the project.
#[test]
fn test_a_drifted_delegation_loses_project_policies() {
    let mine = [resource("user-1", "d", "p"), resource("user-2", "d", "p")];
    let roles: &[&str] = &["member", "reader"];
    let drifted = delegated_shapes()
        .into_iter()
        .find_map(|(n, f)| (n == "drifted app cred").then_some(f));
    let drifted = drifted.expect("drifted shape");
    let got = allowed_as(project_scope("p", "d"), roles, &mine, drifted);
    for lost in [
        "identity/resource/project/show",
        "identity/credential/create",
        "identity/trust/create",
    ] {
        assert!(
            !got.contains(lost),
            "drifted delegation still reaches {lost}"
        );
    }
}

/// A restricted application credential, a trust or any other delegated
/// chain cannot mint or remove application credentials (python keystone
/// refuses it too); only an unrestricted application credential may.
#[test]
fn test_delegation_cannot_manage_application_credentials() {
    let mine = [resource("user-1", "d", "p"), resource("user-2", "d", "p")];
    let roles: &[&str] = &["member", "reader"];
    for (name, shape) in delegated_shapes() {
        let got = allowed_as(project_scope("p", "d"), roles, &mine, shape);
        let unrestricted = name.starts_with("unrestricted") || name.starts_with("drifted");
        for policy in [
            "identity/user/application_credential/create",
            "identity/user/application_credential/delete",
        ] {
            assert_eq!(got.contains(policy), unrestricted, "{name} and {policy}");
        }
    }
}
