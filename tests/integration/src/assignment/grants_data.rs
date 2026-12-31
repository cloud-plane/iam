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

//! The facts handed to a policy, checked by comparing what the policy
//! helper derives from them with what the resolver of authentication derives.

use std::collections::BTreeSet;

use eyre::Result;
use serde_json::{Value, json};
use tracing_test::traced_test;

use openstack_keystone::auth::*;
use openstack_keystone::keystone::ServiceState;
use openstack_keystone_core::auth::ExecutionContext;
use openstack_keystone_core::policy::PolicyEnforcer;
use openstack_keystone_core::policy_grants::{Place, load_facts};
use openstack_keystone_core_types::application_credential::*;
use openstack_keystone_core_types::assignment::*;
use openstack_keystone_core_types::identity::*;
use openstack_keystone_core_types::resource::{Domain, *};
use openstack_keystone_core_types::role::{Role, RoleCreateBuilder, RoleRef};
use openstack_keystone_policy_regorus::RegorusPolicyEnforcer;

use crate::common::{AsyncResourceGuard, get_state};
use crate::identity::{create_group, create_user};
use crate::resource::{create_domain, create_project};
use crate::role::create_role;

const PROBE: &str = r#"package probe

import data.common.grant

default allow := false

allow if grant.project(input.target.role, {"id": input.target.id})

allow if grant.domain(input.target.role, input.target.id)

allow if {
	input.target.id == "system"
	grant.system(input.target.role)
}
"#;

async fn role(state: &ServiceState, name: &str) -> Result<AsyncResourceGuard<Role, ServiceState>> {
    create_role(state, RoleCreateBuilder::default().name(name).build()?).await
}

async fn domain(
    state: &ServiceState,
    name: &str,
) -> Result<AsyncResourceGuard<Domain, ServiceState>> {
    create_domain(
        state,
        DomainCreateBuilder::default()
            .name(name)
            .enabled(true)
            .build()?,
    )
    .await
}

async fn project(
    state: &ServiceState,
    name: &str,
    domain: &Domain,
    parent: Option<&Project>,
    enabled: bool,
) -> Result<AsyncResourceGuard<Project, ServiceState>> {
    let mut data = ProjectCreateBuilder::default();
    data.name(name)
        .domain_id(domain.id.clone())
        .enabled(enabled);
    if let Some(parent) = parent {
        data.parent_id(parent.id.clone());
    }
    create_project(state, data.build()?).await
}

async fn user(
    state: &ServiceState,
    name: &str,
    domain: &Domain,
) -> Result<AsyncResourceGuard<UserResponse, ServiceState>> {
    create_user(
        state,
        UserCreateBuilder::default()
            .name(name)
            .domain_id(domain.id.clone())
            .build()?,
    )
    .await
}

async fn grant(state: &ServiceState, grant: AssignmentCreate) -> Result<()> {
    state
        .provider
        .get_assignment_provider()
        .create_grant(&ExecutionContext::internal(state), grant)
        .await?;
    Ok(())
}

fn subject(user: &UserResponse, context: AuthenticationContext) -> Result<SecurityContext> {
    let auth = AuthenticationResultBuilder::default()
        .context(context)
        .principal(PrincipalInfo {
            identity: IdentityInfo::User(
                UserIdentityInfoBuilder::default()
                    .user_id(user.id.clone())
                    .user(user.clone())
                    .build()?,
            ),
        })
        .build()?;
    Ok(SecurityContext::try_from(auth)?)
}

fn password(user: &UserResponse) -> Result<SecurityContext> {
    subject(user, AuthenticationContext::Password)
}

/// The user's own `openstack:api` token.
fn access_token(user: &UserResponse) -> Result<SecurityContext> {
    subject(
        user,
        AuthenticationContext::OAuth2AccessToken {
            scopes: vec!["openstack:api".to_string()],
        },
    )
}

fn project_scope(project: &Project, domain: &Domain) -> ScopeInfo {
    ScopeInfo::Project {
        project: project.into(),
        project_domain: domain.into(),
    }
}

/// The shared helper of the policies, with a probe asking it.
fn helper() -> Result<(RegorusPolicyEnforcer, tempfile::TempDir)> {
    let dir = tempfile::tempdir()?;
    std::fs::create_dir(dir.path().join("common"))?;
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/../../policy/grant.rego"),
        dir.path().join("common/grant.rego"),
    )?;
    std::fs::write(dir.path().join("probe.rego"), PROBE)?;
    Ok((RegorusPolicyEnforcer::new(dir.path())?, dir))
}

struct Oracle {
    enforcer: RegorusPolicyEnforcer,
    _dir: tempfile::TempDir,
    roles: Vec<String>,
}

impl Oracle {
    /// The roles the policy helper finds on `id` in `facts`.
    fn derived(&self, facts: &Value, id: &str) -> Result<BTreeSet<String>> {
        let mut found = BTreeSet::new();
        for role in &self.roles {
            let input = json!({"facts": facts, "target": {"role": role, "id": id}});
            if self.enforcer.evaluate("probe", input)?.allow {
                found.insert(role.clone());
            }
        }
        Ok(found)
    }
}

/// The roles authentication gives a token of `scope`, none when it refuses.
async fn resolved(
    state: &ServiceState,
    subject: SecurityContext,
    scope: ScopeInfo,
    known: &[String],
) -> BTreeSet<String> {
    match ValidatedSecurityContext::new_for_scope(subject, scope, state).await {
        Ok(ctx) => ctx
            .authorization()
            .and_then(|a| a.effective_roles())
            .unwrap_or_default()
            .iter()
            .filter_map(|r| r.name.clone())
            .filter(|name| known.contains(name))
            .collect(),
        Err(_) => BTreeSet::new(),
    }
}

async fn facts(
    state: &ServiceState,
    ctx: &ValidatedSecurityContext,
    places: &[Place],
) -> Result<Value> {
    let facts = load_facts(state, ctx, places).await?;
    Ok(serde_json::to_value(facts)?)
}

async fn imply(state: &ServiceState, prior: &Role, implied: &Role) -> Result<()> {
    state
        .provider
        .get_role_provider()
        .create_role_imply_rule(&ExecutionContext::internal(state), &prior.id, &implied.id)
        .await?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_policy_derives_the_roles_authentication_resolves() -> Result<()> {
    let (state, _tmp) = get_state().await?;
    let exec = ExecutionContext::internal(&state);
    let d = domain(&state, "d").await?;
    let top = project(&state, "top", &d, None, true).await?;
    let mid = project(&state, "mid", &d, Some(&top), true).await?;
    let leaf = project(&state, "leaf", &d, Some(&mid), true).await?;
    let sibling = project(&state, "sibling", &d, None, true).await?;
    let off = project(&state, "off", &d, None, false).await?;
    let u = user(&state, "u", &d).await?;
    let group = create_group(
        &state,
        GroupCreateBuilder::default()
            .name("g")
            .domain_id(d.id.clone())
            .build()?,
    )
    .await?;
    state
        .provider
        .get_identity_provider()
        .add_user_to_group(&exec, &u.id, &group.id)
        .await?;

    let admin = role(&state, "admin").await?;
    let names = [
        "manager",
        "member",
        "reader",
        "direct",
        "by_group",
        "from_domain",
        "from_top",
        "on_domain",
        "on_sibling",
    ];
    let mut roles = Vec::new();
    for name in names {
        roles.push(role(&state, name).await?);
    }
    let by_name = |name: &str| -> Result<&Role> {
        roles
            .iter()
            .map(|r| &**r)
            .find(|r| r.name == name)
            .ok_or_else(|| eyre::eyre!("no role {name}"))
    };
    let manager = by_name("manager")?;
    let member = by_name("member")?;
    let reader = by_name("reader")?;
    imply(&state, manager, member).await?;
    imply(&state, member, reader).await?;
    // A domain role named like a global one must not pass for it.
    let shadow = create_role(
        &state,
        RoleCreateBuilder::default()
            .name("admin")
            .domain_id(d.id.clone())
            .build()?,
    )
    .await?;
    imply(&state, &shadow, reader).await?;

    for g in [
        AssignmentCreate::user_project(&u.id, &leaf.id, &by_name("direct")?.id, false),
        AssignmentCreate::group_project(&group.id, &leaf.id, &by_name("by_group")?.id, false),
        AssignmentCreate::user_domain(&u.id, &d.id, &by_name("from_domain")?.id, true),
        AssignmentCreate::user_domain(&u.id, &d.id, &by_name("on_domain")?.id, false),
        AssignmentCreate::user_project(&u.id, &top.id, &by_name("from_top")?.id, true),
        AssignmentCreate::group_project(&group.id, &mid.id, &manager.id, false),
        AssignmentCreate::user_project(&u.id, &sibling.id, &by_name("on_sibling")?.id, false),
        AssignmentCreate::user_project(&u.id, &sibling.id, &shadow.id, false),
        AssignmentCreate::user_project(&u.id, &off.id, &admin.id, false),
        AssignmentCreate::user_system(&u.id, "system", &member.id, false),
        AssignmentCreate::group_project(&group.id, &leaf.id, &member.id, false),
    ] {
        grant(&state, g).await?;
    }

    let (enforcer, dir) = helper()?;
    let mut known: Vec<String> = names.iter().map(|n| n.to_string()).collect();
    known.push("admin".to_string());
    let oracle = Oracle {
        enforcer,
        _dir: dir,
        roles: known.clone(),
    };

    let system = ScopeInfo::System("system".to_string());
    let targets = [
        (
            Place::Project(top.id.clone()),
            project_scope(&top, &d),
            top.id.clone(),
        ),
        (
            Place::Project(mid.id.clone()),
            project_scope(&mid, &d),
            mid.id.clone(),
        ),
        (
            Place::Project(leaf.id.clone()),
            project_scope(&leaf, &d),
            leaf.id.clone(),
        ),
        (
            Place::Project(sibling.id.clone()),
            project_scope(&sibling, &d),
            sibling.id.clone(),
        ),
        (
            Place::Project(off.id.clone()),
            project_scope(&off, &d),
            off.id.clone(),
        ),
        (
            Place::Domain(d.id.clone()),
            ScopeInfo::Domain((&*d).into()),
            d.id.clone(),
        ),
    ];

    let unscoped =
        ValidatedSecurityContext::new_for_scope(access_token(&u)?, ScopeInfo::Unscoped, &state)
            .await?;
    for (place, scope, id) in &targets {
        let expected = resolved(&state, password(&u)?, scope.clone(), &known).await;
        let sent = facts(&state, &unscoped, std::slice::from_ref(place)).await?;
        assert_eq!(oracle.derived(&sent, id)?, expected, "unscoped {place:?}");

        // A scoped token gets the facts of its scope, whatever is asked.
        if let Ok(scoped) =
            ValidatedSecurityContext::new_for_scope(password(&u)?, scope.clone(), &state).await
        {
            let sent = facts(&state, &scoped, &[Place::Project(sibling.id.clone())]).await?;
            assert_eq!(oracle.derived(&sent, id)?, expected, "scoped {place:?}");
        }
    }
    // What is sent: role names per place, nothing left to derive. Without a
    // scope only a role on the system reaches everything.
    let sent = facts(&state, &unscoped, &[Place::Project(sibling.id.clone())]).await?;
    assert_eq!(
        sent,
        json!({
            "systems": {"all": ["member", "reader"]},
            "domains": {},
            "projects": {&sibling.id: ["from_domain", "on_sibling", "reader"]},
            "anywhere": ["member", "reader"],
            "global": ["member", "reader"],
        })
    );

    // Many places asked at once: each holds what it holds alone. Nothing is
    // held in a disabled domain or project, or in an unknown one.
    let closed = create_domain(
        &state,
        DomainCreateBuilder::default()
            .name("closed")
            .enabled(false)
            .build()?,
    )
    .await?;
    grant(
        &state,
        AssignmentCreate::user_domain(&u.id, &closed.id, &member.id, false),
    )
    .await?;
    let mut places: Vec<Place> = targets.iter().map(|(place, ..)| place.clone()).collect();
    places.push(Place::Domain(closed.id.clone()));
    places.push(Place::Project("unknown".to_string()));
    let all = facts(&state, &unscoped, &places).await?;
    for (place, _, id) in &targets {
        let alone = facts(&state, &unscoped, std::slice::from_ref(place)).await?;
        assert_eq!(
            oracle.derived(&all, id)?,
            oracle.derived(&alone, id)?,
            "{place:?}"
        );
    }
    assert_eq!(all["domains"].get(&closed.id), None);
    assert_eq!(all["projects"].get(&off.id), None);
    assert_eq!(all["projects"].get("unknown"), None);

    // Only a user's own access token is resolved without a scope.
    let unscoped_password =
        ValidatedSecurityContext::new_for_scope(password(&u)?, ScopeInfo::Unscoped, &state).await?;
    assert_eq!(
        facts(&state, &unscoped_password, &[]).await?,
        json!({"systems": {}, "domains": {}, "projects": {}, "anywhere": [], "global": []})
    );

    // A scoped token's roles are used as they are, not resolved again.
    let scoped =
        ValidatedSecurityContext::new_for_scope(password(&u)?, project_scope(&sibling, &d), &state)
            .await?;
    let before = facts(&state, &scoped, &[]).await?;
    grant(
        &state,
        AssignmentCreate::user_project(&u.id, &sibling.id, &by_name("direct")?.id, false),
    )
    .await?;
    assert_eq!(facts(&state, &scoped, &[]).await?, before);

    let expected = resolved(&state, password(&u)?, system, &known).await;
    let sent = facts(&state, &unscoped, &[]).await?;
    assert_eq!(oracle.derived(&sent, "system")?, expected, "system");

    // An application credential keeps the roles frozen in it that the user
    // still holds, and nothing is implied from them.
    let cred = state
        .provider
        .get_application_credential_provider()
        .create_application_credential(
            &exec,
            ApplicationCredentialCreate {
                name: "c".to_string(),
                project_id: leaf.id.clone(),
                roles: vec![
                    RoleRef::from(member.clone()),
                    RoleRef::from(by_name("direct")?.clone()),
                ],
                secret: Some("secret".into()),
                user_id: u.id.clone(),
                ..Default::default()
            },
        )
        .await?;
    let auth = state
        .provider
        .get_application_credential_provider()
        .authenticate_by_application_credential(
            &exec,
            &ApplicationCredentialAuthRequest {
                secret: "secret".into(),
                credential: ApplicationCredentialAuthData::Id(ApplicationCredentialAuthById {
                    id: cred.id.clone(),
                    user: None,
                }),
            },
        )
        .await?;
    let delegated = SecurityContext::try_from(auth)?;
    for revoke in [false, true] {
        if revoke {
            state
                .provider
                .get_assignment_provider()
                .revoke_grant(
                    &exec,
                    AssignmentBuilder::default()
                        .actor_id(u.id.clone())
                        .target_id(leaf.id.clone())
                        .role_id(by_name("direct")?.id.clone())
                        .r#type(AssignmentType::UserProject)
                        .inherited(false)
                        .build()?,
                )
                .await?;
        }
        let ctx = ValidatedSecurityContext::new_for_scope(
            delegated.clone(),
            project_scope(&leaf, &d),
            &state,
        )
        .await?;
        let expected = resolved(&state, delegated.clone(), project_scope(&leaf, &d), &known).await;
        let sent = facts(&state, &ctx, &[Place::Project(sibling.id.clone())]).await?;
        assert_eq!(
            oracle.derived(&sent, &leaf.id)?,
            expected,
            "revoked: {revoke}"
        );
        assert_eq!(oracle.derived(&sent, &sibling.id)?, BTreeSet::new());
        assert_eq!(!expected.contains("direct"), revoke);
        // The user holds `reader` through `member`, the credential does not.
        assert!(expected.contains("member") && !expected.contains("reader"));
    }
    Ok(())
}

/// Who may list which users without a scope, decided by the live policy.
#[tokio::test]
#[traced_test]
async fn test_user_list_without_a_scope() -> Result<()> {
    let (state, _tmp) = get_state().await?;
    let d1 = domain(&state, "d1").await?;
    let d2 = domain(&state, "d2").await?;
    let p = project(&state, "p", &d1, None, true).await?;
    let admin = role(&state, "admin").await?;
    let reader = role(&state, "reader").await?;
    imply(&state, &admin, &reader).await?;

    let cloud_admin = user(&state, "cloud", &d1).await?;
    let project_admin = user(&state, "project", &d1).await?;
    let domain_reader = user(&state, "domain", &d1).await?;
    for g in [
        AssignmentCreate::user_system(&cloud_admin.id, "system", &admin.id, false),
        AssignmentCreate::user_project(&project_admin.id, &p.id, &admin.id, false),
        AssignmentCreate::user_domain(&domain_reader.id, &d1.id, &reader.id, false),
    ] {
        grant(&state, g).await?;
    }

    let enforcer = RegorusPolicyEnforcer::new(std::path::Path::new(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../policy"
    )))?;
    // [every user, users of d1, users of d2]
    for (who, expected) in [
        (&cloud_admin, [true, true, true]),
        (&project_admin, [false, false, false]),
        (&domain_reader, [false, true, false]),
    ] {
        let ctx = ValidatedSecurityContext::new_for_scope(
            access_token(who)?,
            ScopeInfo::Unscoped,
            &state,
        )
        .await?;
        for (domain_id, allowed) in [None, Some(&d1.id), Some(&d2.id)].into_iter().zip(expected) {
            let places: Vec<Place> = domain_id
                .iter()
                .map(|id| Place::Domain((*id).clone()))
                .collect();
            let facts = load_facts(&state, &ctx, &places).await?;
            let target = json!({"user": {"domain_id": domain_id}});
            let decision = enforcer
                .enforce_with_facts("identity/user/list", &ctx, &facts, target, None)
                .await;
            assert_eq!(decision.is_ok(), allowed, "{} {domain_id:?}", who.name);
        }
    }
    Ok(())
}

/// (role id, role name) pairs of a listing.
fn pairs(assignments: &[Assignment]) -> BTreeSet<(String, Option<String>)> {
    assignments
        .iter()
        .map(|a| (a.role_id.clone(), a.role_name.clone()))
        .collect()
}

/// Asking for many targets at once gives, per target, what the effective
/// listing of that one target gives.
#[tokio::test]
#[traced_test]
async fn test_batched_roles_match_the_listing_of_each_target() -> Result<()> {
    let (state, _tmp) = get_state().await?;
    let exec = ExecutionContext::internal(&state);
    let d1 = domain(&state, "d1").await?;
    let d2 = domain(&state, "d2").await?;
    let top = project(&state, "top", &d1, None, true).await?;
    let mid = project(&state, "mid", &d1, Some(&top), true).await?;
    let leaf = project(&state, "leaf", &d1, Some(&mid), true).await?;
    let other = project(&state, "other", &d2, None, true).await?;
    let u = user(&state, "u", &d1).await?;
    let group = create_group(
        &state,
        GroupCreateBuilder::default()
            .name("g")
            .domain_id(d1.id.clone())
            .build()?,
    )
    .await?;
    state
        .provider
        .get_identity_provider()
        .add_user_to_group(&exec, &u.id, &group.id)
        .await?;

    let mut roles = Vec::new();
    for name in [
        "a", "b", "c", "on_top", "from_top", "from_d1", "on_d1", "by_group",
    ] {
        roles.push(role(&state, name).await?);
    }
    let id = |i: usize| roles[i].id.as_str();
    imply(&state, &roles[0], &roles[1]).await?;
    imply(&state, &roles[1], &roles[2]).await?;
    let domain_role = create_role(
        &state,
        RoleCreateBuilder::default()
            .name("own")
            .domain_id(d1.id.clone())
            .build()?,
    )
    .await?;
    imply(&state, &domain_role, &roles[2]).await?;

    for g in [
        AssignmentCreate::user_project(&u.id, &top.id, id(3), false),
        AssignmentCreate::user_project(&u.id, &top.id, id(4), true),
        AssignmentCreate::user_domain(&u.id, &d1.id, id(5), true),
        AssignmentCreate::user_domain(&u.id, &d1.id, id(6), false),
        AssignmentCreate::group_project(&group.id, &mid.id, id(0), true),
        AssignmentCreate::group_domain(&group.id, &d2.id, id(7), true),
        AssignmentCreate::user_project(&u.id, &leaf.id, &domain_role.id, false),
        AssignmentCreate::user_system(&u.id, "system", id(1), false),
    ] {
        grant(&state, g).await?;
    }

    let mut targets = vec![RoleTarget::System("system".to_string())];
    targets.extend([&d1, &d2].map(|d| RoleTarget::Domain(d.id.clone())));
    targets.extend([&top, &mid, &leaf, &other].map(|p| RoleTarget::Project(p.id.clone())));
    let assignments = state.provider.get_assignment_provider();
    let batched = assignments
        .list_user_roles_on_targets(&exec, &u.id, &targets)
        .await?;

    for target in &targets {
        let mut params = RoleAssignmentListParametersBuilder::default();
        params
            .user_id(&u.id)
            .include_names(true)
            .effective(true)
            .resolve_implied_roles(true);
        match target {
            RoleTarget::Project(id) => params.project_id(id),
            RoleTarget::Domain(id) => params.domain_id(id),
            RoleTarget::System(id) => params.system_id(id),
        };
        let single = assignments
            .list_role_assignments(&exec, &params.build()?)
            .await?;
        let got = batched.get(target).map(Vec::as_slice).unwrap_or_default();
        assert_eq!(pairs(got), pairs(&single), "{target:?}");
    }
    // The comparison is not of empty sets.
    let on_leaf = &batched[&RoleTarget::Project(leaf.id.clone())];
    assert!(pairs(on_leaf).len() >= 5, "{on_leaf:?}");
    Ok(())
}
