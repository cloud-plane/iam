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

use std::collections::HashMap;

use openstack_keystone_core_types::auth::{
    AuthenticationContext, AuthzInfoBuilder, IdentityInfo, PrincipalInfo, ScopeInfo,
    SecurityContextTestingBuilder, TrustProjectInfo, UserIdentityInfo,
};
use openstack_keystone_core_types::identity::{UserOptions, UserResponse, UserResponseBuilder};
use openstack_keystone_core_types::resource::Project;
use openstack_keystone_core_types::role::{RoleRef, RoleRefBuilder};
use openstack_keystone_core_types::trust::Trust;

use crate::assignment::MockAssignmentProvider;
use crate::identity::MockIdentityProvider;
use crate::provider::Provider;
use crate::role::MockRoleProvider;
use crate::tests::get_mocked_state;
use crate::trust::MockTrustProvider;

use super::*;

use openstack_keystone_core_types::assignment::{
    Assignment, AssignmentType, RoleAssignmentListParameters,
};

pub(super) fn make_user_identity(user_id: impl Into<String>) -> PrincipalInfo {
    let uid = user_id.into();
    let u = UserResponse {
        id: uid.clone(),
        domain_id: "d1".to_string(),
        enabled: true,
        name: "u".to_string(),
        extra: HashMap::new(),
        default_project_id: None,
        federated: None,
        options: UserOptions::default(),
        password_expires_at: None,
    };
    let ui = UserIdentityInfo {
        user_id: uid.clone(),
        user: Some(u),
        user_core: None,
        user_domain: Some(openstack_keystone_core_types::resource::DomainRef {
            id: "d1".to_string(),
            enabled: true,
            name: "default".to_string(),
        }),
        user_groups: Vec::new(),
    };
    PrincipalInfo {
        identity: IdentityInfo::User(ui),
    }
}

fn make_project(pid: impl Into<String>) -> Project {
    let pid = pid.into();
    Project {
        tags: Default::default(),
        id: pid.clone(),
        domain_id: "d1".to_string(),
        enabled: true,
        name: "p".to_string(),
        description: None,
        is_domain: false,
        parent_id: None,
        extra: HashMap::new(),
        options: Default::default(),
    }
}

pub(super) fn make_project_scope(pid: impl Into<String>) -> ScopeInfo {
    ScopeInfo::Project {
        project: make_project(pid).into(),
        project_domain: openstack_keystone_core_types::resource::DomainRef {
            id: "d1".to_string(),
            enabled: true,
            name: "default".to_string(),
        },
    }
}

pub(super) fn make_domain_scope(did: impl Into<String>) -> ScopeInfo {
    ScopeInfo::Domain(openstack_keystone_core_types::resource::DomainRef {
        id: did.into(),
        enabled: true,
        name: "default".to_string(),
    })
}

pub(super) fn make_trust_scope(
    trustor: impl Into<String>,
    trustee: impl Into<String>,
    project: &str,
    roles: Option<Vec<RoleRef>>,
) -> ScopeInfo {
    ScopeInfo::TrustProject(Box::new(TrustProjectInfo {
        trust: Trust {
            id: "t1".to_string(),
            trustor_user_id: trustor.into(),
            trustee_user_id: trustee.into(),
            impersonation: false,
            project_id: None,
            expires_at: None,
            deleted_at: None,
            extra: None,
            remaining_uses: None,
            redelegated_trust_id: None,
            redelegation_count: None,
            roles,
        },
        project: make_project(project).into(),
        project_domain: openstack_keystone_core_types::resource::DomainRef {
            id: "d1".to_string(),
            enabled: true,
            name: "default".to_string(),
        },
    }))
}

pub(super) fn assignment_with_role(rid: impl Into<String>) -> Assignment {
    assignment_with_role_actor(rid, "uid")
}

pub(super) fn assignment_with_role_actor(
    rid: impl Into<String>,
    actor: impl Into<String>,
) -> Assignment {
    Assignment {
        actor_id: actor.into(),
        role_id: rid.into(),
        role_name: Some("admin".to_string()),
        target_id: "target".to_string(),
        r#type: AssignmentType::UserProject,
        inherited: false,
        implied_via: None,
    }
}

pub(super) fn role_ref(id: impl Into<String>, name: impl Into<String>) -> RoleRef {
    RoleRefBuilder::default().id(id).name(name).build().unwrap()
}

#[tokio::test]
async fn test_new_for_scope_explicit_empty_roles_error() {
    let uid = "uid";
    let pid = "pid";
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q: &RoleAssignmentListParameters| {
            q.user_id.as_deref() == Some(uid)
                && q.project_id.as_deref() == Some(pid)
                && q.effective == Some(true)
                && q.include_names == Some(true)
        })
        .returning(move |_e, _q| Ok(vec![]));
    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_assignment(assignment_mock)),
    )
    .await;
    let authz = AuthzInfoBuilder::default()
        .scope(make_project_scope(pid))
        .roles(Vec::new())
        .build()
        .unwrap();
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity(uid))
        .authorization(authz)
        .build();
    let result =
        ValidatedSecurityContext::new_for_scope(ctx, make_project_scope(pid), &state).await;
    assert!(matches!(
        result,
        Err(AuthenticationError::ActorHasNoRolesOnTarget)
    ));
}

/// `populate_user_domain` must actually populate the field: `validate()`
/// (called immediately after, per the comment "Populate user_domain
/// before validation, since validate() requires it") fails closed when
/// a `UserIdentityInfo` has no `user_domain`, so a no-op here would
/// surface as the whole request being rejected, not silently
/// succeeding with a missing domain. Catches the function body being
/// replaced with `()`.
#[tokio::test]
async fn test_new_for_scope_populates_missing_user_domain_from_resource_provider() {
    use crate::resource::MockResourceProvider;

    let mut resource_mock = MockResourceProvider::default();
    resource_mock
        .expect_get_domain_ref()
        .withf(|_e, domain_id: &str| domain_id == "d1")
        .returning(|_e, id| {
            Ok(Some(openstack_keystone_core_types::resource::DomainRef {
                id: id.to_string(),
                name: "d1".to_string(),
                enabled: true,
            }))
        });

    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_resource(resource_mock)),
    )
    .await;

    let user = UserResponseBuilder::default()
        .id("uid")
        .domain_id("d1")
        .enabled(true)
        .name("uid")
        .build()
        .unwrap();
    let principal = PrincipalInfo {
        identity: IdentityInfo::User(UserIdentityInfo {
            user_id: "uid".to_string(),
            user: Some(user),
            user_core: None,
            user_domain: None,
            user_groups: Vec::new(),
        }),
    };

    let authz = AuthzInfoBuilder::default()
        .scope(ScopeInfo::Unscoped)
        .roles(Vec::new())
        .build()
        .unwrap();
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(principal)
        .authorization(authz)
        .build();

    let result = ValidatedSecurityContext::new_for_scope(ctx, ScopeInfo::Unscoped, &state).await;

    let validated =
        result.expect("user_domain should have been populated, allowing validate() to succeed");
    match &validated.0.principal().identity {
        IdentityInfo::User(ui) => {
            assert_eq!(ui.user_domain.as_ref().map(|d| d.id.as_str()), Some("d1"));
        }
        _ => panic!("expected a User identity"),
    }
}

// Unscoped scope must succeed with zero effective roles.  The assignment
// provider must never be called (no mock needed).
#[tokio::test]
async fn test_new_for_scope_unscoped_success() {
    let state = get_mocked_state(None, None).await;
    // Build a context that already carries an Unscoped authorization so the
    // scope-boundary check is skipped entirely (scopes are equal).
    let authz = AuthzInfoBuilder::default()
        .scope(ScopeInfo::Unscoped)
        .roles(Vec::new())
        .build()
        .unwrap();
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity("uid"))
        .authorization(authz)
        .build();

    let result = ValidatedSecurityContext::new_for_scope(ctx, ScopeInfo::Unscoped, &state).await;

    // Must succeed and carry zero effective roles — the Unscoped path in
    // calculate_effective_roles returns Vec::new() and skips the
    // ActorHasNoRolesOnTarget guard.
    let validated = result.unwrap();

    // Access the roles via the authorization state getter
    let roles = validated.0.authorization().unwrap().effective_roles();
    assert!(roles.is_none() || roles.unwrap().is_empty());
}

// The stored-scope variant must validate from the scope the context
// already carries — the token re-validation path uses it to avoid
// cloning the scope out and passing it back in.
#[tokio::test]
async fn test_new_for_scope_stored_uses_stored_scope() {
    let state = get_mocked_state(None, None).await;
    let authz = AuthzInfoBuilder::default()
        .scope(ScopeInfo::Unscoped)
        .roles(Vec::new())
        .build()
        .unwrap();
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity("uid"))
        .authorization(authz)
        .build();

    let result = ValidatedSecurityContext::new_for_scope_stored(ctx, &state).await;

    let validated = result.unwrap();
    assert!(matches!(
        validated.0.authorization().unwrap().scope,
        ScopeInfo::Unscoped
    ));
    let roles = validated.0.authorization().unwrap().effective_roles();
    assert!(roles.is_none() || roles.unwrap().is_empty());
}

// A stored-scope context without an authorization carries no scope to
// validate, so it must be rejected.
#[tokio::test]
async fn test_new_for_scope_stored_requires_authorization() {
    let state = get_mocked_state(None, None).await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity("uid"))
        .build();

    let result = ValidatedSecurityContext::new_for_scope_stored(ctx, &state).await;

    assert!(matches!(
        result,
        Err(AuthenticationError::SecurityContextNotResolved)
    ));
}

// A context whose expires_at is in the past must fail with
// AuthTokenExpired before any role/scope checks run.
#[tokio::test]
async fn test_new_for_scope_expired_token_fails() {
    let state = get_mocked_state(None, None).await;
    let authz = AuthzInfoBuilder::default()
        .scope(ScopeInfo::Unscoped)
        .roles(Vec::new())
        .build()
        .unwrap();
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity("uid"))
        .authorization(authz)
        .expires_at(Utc::now() - chrono::Duration::seconds(60))
        .build();

    let result = ValidatedSecurityContext::new_for_scope(ctx, ScopeInfo::Unscoped, &state).await;

    assert!(matches!(result, Err(AuthenticationError::AuthTokenExpired)));
}

// Project-scoped context with a live assignment must succeed and surface
// exactly that one role as an effective role.
#[tokio::test]
async fn test_new_for_scope_project_scoped_success() {
    let uid = "uid";
    let pid = "pid";
    let rid = "admin_role";

    // Strict predicate: must be called once for this user+project combination
    // with the exact flags used by resolve_project_default_roles.
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q: &RoleAssignmentListParameters| {
            q.user_id.as_deref() == Some(uid)
                && q.project_id.as_deref() == Some(pid)
                && q.effective == Some(true)
                && q.include_names == Some(true)
                && q.domain_id.is_none()
                && q.system_id.is_none()
        })
        .returning(move |_e, _q| Ok(vec![assignment_with_role(rid)]));

    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_assignment(assignment_mock)),
    )
    .await;

    // Pre-set the same project scope so the boundary check is skipped.
    let authz = AuthzInfoBuilder::default()
        .scope(make_project_scope(pid))
        .roles(Vec::new())
        .build()
        .unwrap();
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity(uid))
        .authorization(authz)
        .build();

    let result =
        ValidatedSecurityContext::new_for_scope(ctx, make_project_scope(pid), &state).await;

    // Must succeed; effective roles must contain exactly the one role the
    // assignment provider returned.
    let validated = result.unwrap();

    // Access the roles via the authorization state getter
    let roles = validated
        .0
        .authorization()
        .unwrap()
        .effective_roles()
        .unwrap();
    assert_eq!(roles.len(), 1);
    assert_eq!(roles[0].id, rid);
}

// Project-scoped context where the assignment provider returns nothing must
// fail with ActorHasNoRolesOnTarget.
#[tokio::test]
async fn test_new_for_scope_project_scoped_no_roles_fails() {
    let uid = "uid";
    let pid = "pid";

    // Same strict predicate as Test 2 — the provider IS called but returns
    // an empty list, triggering the ActorHasNoRolesOnTarget guard.
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q: &RoleAssignmentListParameters| {
            q.user_id.as_deref() == Some(uid)
                && q.project_id.as_deref() == Some(pid)
                && q.effective == Some(true)
                && q.include_names == Some(true)
                && q.domain_id.is_none()
                && q.system_id.is_none()
        })
        .returning(|_, _| Ok(Vec::<Assignment>::new()));

    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_assignment(assignment_mock)),
    )
    .await;

    let authz = AuthzInfoBuilder::default()
        .scope(make_project_scope(pid))
        .roles(Vec::new())
        .build()
        .unwrap();
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity(uid))
        .authorization(authz)
        .build();

    let result =
        ValidatedSecurityContext::new_for_scope(ctx, make_project_scope(pid), &state).await;

    // calculate_effective_roles sees an empty, non-Unscoped result and must
    // return ActorHasNoRolesOnTarget.
    assert!(matches!(
        result,
        Err(AuthenticationError::ActorHasNoRolesOnTarget)
    ));
}

// Companion positive case: an admin principal with no roles on the
// target scope must NOT trip `ActorHasNoRolesOnTarget` — `is_admin`
// bypasses the check. Catches `delete !` on `!ctx.is_admin()`.
#[tokio::test]
async fn test_new_for_scope_admin_with_no_roles_on_target_is_allowed() {
    let uid = "uid";
    let pid = "pid";

    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .returning(|_, _| Ok(Vec::<Assignment>::new()));

    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_assignment(assignment_mock)),
    )
    .await;

    let authz = AuthzInfoBuilder::default()
        .scope(make_project_scope(pid))
        .roles(Vec::new())
        .build()
        .unwrap();
    let mut ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity(uid))
        .authorization(authz)
        .build();
    ctx.set_is_admin();

    let result =
        ValidatedSecurityContext::new_for_scope(ctx, make_project_scope(pid), &state).await;

    assert!(result.is_ok());
}

/// `correlation_id()` returns whatever was attached via
/// `set_correlation_id`, and falls back to `"unknown"` (never panics or
/// returns an empty string) when none was ever set -- used by
/// `audited_op!` to stamp the compensating local log when the
/// post-audit critical channel is full.
#[test]
fn correlation_id_reflects_set_value_and_falls_back_to_unknown() {
    let mut ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity("uid"))
        .build();
    ctx.set_correlation_id("req-42");
    let vsc = ValidatedSecurityContext::test_new(ctx);
    assert_eq!(vsc.correlation_id(), "req-42");

    let ctx_without_correlation_id = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity("uid"))
        .build();
    let vsc_without_correlation_id = ValidatedSecurityContext::test_new(ctx_without_correlation_id);
    assert_eq!(vsc_without_correlation_id.correlation_id(), "unknown");
}

/// `peer_addr()` returns whatever was attached via `set_peer_addr` (on
/// either `SecurityContext` or, via the `ValidatedSecurityContext`
/// delegate, after the context is already wrapped), and `None` when never
/// set -- mirrors `correlation_id`'s set-after-construction shape, used so
/// the `Auth` extractor / login handler can stamp the resolved client IP
/// onto an already-built context.
#[test]
fn peer_addr_reflects_set_value_and_defaults_to_none() {
    let mut ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity("uid"))
        .build();
    ctx.set_peer_addr("203.0.113.42");
    let mut vsc = ValidatedSecurityContext::test_new(ctx);
    assert_eq!(vsc.inner().peer_addr(), Some("203.0.113.42"));

    // Delegate setter on ValidatedSecurityContext itself (needed where only
    // the wrapped VSC is in hand, e.g. the X-Auth-Token branch of `Auth`).
    vsc.set_peer_addr("198.51.100.7");
    assert_eq!(vsc.inner().peer_addr(), Some("198.51.100.7"));

    let ctx_without_peer_addr = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity("uid"))
        .build();
    let vsc_without_peer_addr = ValidatedSecurityContext::test_new(ctx_without_peer_addr);
    assert_eq!(vsc_without_peer_addr.inner().peer_addr(), None);
}

// OSSA-2026-005 / CVE-2026-33551 / OSSA-2026-015 regression matrix:
// drives `ValidatedSecurityContext::new_for_scope()` end-to-end (not
// just `calculate_effective_roles` in isolation) across every scope
// shape a delegated auth (Trust, ApplicationCredential) can legally
// present, and asserts the resulting effective roles never exceed the
// delegation's own restricted role set -- even when the delegating
// principal personally holds broader roles on the target project. See
// `doc/src/contributor/security-model.md` I4 and its reviewer-checklist item
// "New scope shape or redemption path for a delegated auth?".
#[tokio::test]
async fn test_new_for_scope_delegated_roles_never_exceed_delegation_matrix() {
    let trustor = "trustor";
    let appcred_owner = "appcred_owner";
    let pid = "pid";
    let allowed_rid = "reader";
    let escalated_rid = "admin";

    // The delegating principal (trustor, or the app-cred owner) holds
    // BOTH roles on the project; the delegation itself (trust.roles /
    // application_credential.roles) restricts to just `allowed_rid`.
    // A correct implementation must never let the wider assignment
    // leak through.
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(move |_, q: &RoleAssignmentListParameters| q.project_id.as_deref() == Some(pid))
        .returning(move |_e, q: &RoleAssignmentListParameters| {
            let actor = q.user_id.clone().unwrap_or_default();
            Ok(vec![
                assignment_with_role_actor(allowed_rid, &actor),
                assignment_with_role_actor(escalated_rid, &actor),
            ])
        });
    let mut role_mock = MockRoleProvider::default();
    role_mock
        .expect_expand_implied_roles()
        .returning(|_e, _roles| Ok(()));
    let mut trust_mock = MockTrustProvider::default();
    trust_mock
        .expect_validate_trust_delegation_chain()
        .returning(|_e, _trust| Ok(true));
    let mut identity_mock = MockIdentityProvider::default();
    identity_mock.expect_get_user().returning(|_e, id| {
        Ok(Some(
            UserResponseBuilder::default()
                .id(id)
                .domain_id("d1")
                .enabled(true)
                .name(id)
                .build()
                .unwrap(),
        ))
    });
    let state = get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_assignment(assignment_mock)
                .mock_role(role_mock)
                .mock_trust(trust_mock)
                .mock_identity(identity_mock),
        ),
    )
    .await;

    // Case 1: Trust presented on its native TrustProject scope, as
    // reconstructed when an already-issued trust token is re-presented
    // (`TokenService::build_authz_info_from_fernet_token` +
    // `SecurityContext::set_authorization`): `authorization` is
    // pre-set to the trust's own scope, which `new_for_scope` then
    // re-confirms is unchanged rather than re-running boundary
    // validation (see this function's doc comment).
    let trust = Trust {
        id: "t1".to_string(),
        trustor_user_id: trustor.to_string(),
        trustee_user_id: "trustee".to_string(),
        impersonation: false,
        project_id: Some(pid.to_string()),
        expires_at: None,
        deleted_at: None,
        extra: None,
        remaining_uses: None,
        redelegated_trust_id: None,
        redelegation_count: None,
        roles: Some(vec![role_ref(allowed_rid, "reader")]),
    };
    let trust_project_scope = ScopeInfo::TrustProject(Box::new(TrustProjectInfo {
        trust: trust.clone(),
        project: make_project(pid).into(),
        project_domain: openstack_keystone_core_types::resource::DomainRef {
            id: "d1".to_string(),
            enabled: true,
            name: "default".to_string(),
        },
    }));
    let authz = AuthzInfoBuilder::default()
        .scope(trust_project_scope.clone())
        .roles(Vec::new())
        .build()
        .unwrap();
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Trust {
            trust: trust.clone(),
            token: None,
        })
        .principal(make_user_identity("trustee"))
        .authorization(authz)
        .build();
    let validated = ValidatedSecurityContext::new_for_scope(ctx, trust_project_scope, &state)
        .await
        .unwrap();
    let roles = validated
        .0
        .authorization()
        .unwrap()
        .effective_roles()
        .unwrap();
    assert_eq!(roles.len(), 1, "trust/TrustProject: {roles:?}");
    assert_eq!(roles[0].id, allowed_rid);

    // Case 2: the same trust reconstructed on a bare Project scope --
    // the shape an EC2 credential minted under this trust presents at
    // `/v3/ec2tokens` redemption.
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Trust {
            trust: trust.clone(),
            token: None,
        })
        .principal(make_user_identity("trustee"))
        .build();
    let validated = ValidatedSecurityContext::new_for_scope(ctx, make_project_scope(pid), &state)
        .await
        .unwrap();
    let roles = validated
        .0
        .authorization()
        .unwrap()
        .effective_roles()
        .unwrap();
    assert_eq!(roles.len(), 1, "trust/Project (EC2 shape): {roles:?}");
    assert_eq!(roles[0].id, allowed_rid);

    // Case 3: a restricted application credential on its (only legal)
    // Project scope.
    let ac = openstack_keystone_core_types::application_credential::ApplicationCredential {
        id: "ac1".to_string(),
        user_id: appcred_owner.to_string(),
        project_id: pid.to_string(),
        name: "cred".to_string(),
        description: None,
        roles: vec![role_ref(allowed_rid, "reader")],
        unrestricted: false,
        expires_at: None,
        access_rules: None,
    };
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::ApplicationCredential {
            application_credential: ac,
            token: None,
        })
        .principal(make_user_identity(appcred_owner))
        .build();
    let validated = ValidatedSecurityContext::new_for_scope(ctx, make_project_scope(pid), &state)
        .await
        .unwrap();
    let roles = validated
        .0
        .authorization()
        .unwrap()
        .effective_roles()
        .unwrap();
    assert_eq!(roles.len(), 1, "application_credential/Project: {roles:?}");
    assert_eq!(roles[0].id, allowed_rid);
}

/// Gate D compile-time exhaustiveness anchor (security review V1/V2,
/// issue #981): unlike [`AuthenticationContext::is_delegated`] (a
/// `matches!` over an explicit allow-list, which silently keeps
/// compiling if a variant is added), this match has **no wildcard
/// arm** -- every current variant is named, so adding a new
/// `AuthenticationContext` variant anywhere in the codebase without
/// also classifying it here is a compile error, not a silently-passing
/// test. `test_delegation_scope_kind_matrix_roles_never_exceed_delegation`
/// below is driven from this classification, not from `is_delegated()`.
fn is_delegating_auth_context(ctx: &AuthenticationContext) -> bool {
    match ctx {
        AuthenticationContext::ApplicationCredential { .. } => true,
        AuthenticationContext::Trust { .. } => true,
        AuthenticationContext::ServiceGrant { .. } => true,
        // Delegating only when the exchanged subject was; a plain subject
        // has no delegation role set to stay within.
        AuthenticationContext::OnBehalfOf {
            delegated_role_ids, ..
        } => delegated_role_ids.is_some(),
        // The service acting as itself delegates nothing and holds no
        // roles (unscoped only).
        AuthenticationContext::ServiceClient { .. }
        // A user's own access token delegates nothing and holds no roles
        // (unscoped only).
        | AuthenticationContext::OAuth2AccessToken { .. }
        | AuthenticationContext::Oidc { .. }
        | AuthenticationContext::K8s(_)
        | AuthenticationContext::Password
        | AuthenticationContext::Admin
        | AuthenticationContext::Token(_)
        | AuthenticationContext::WebauthN
        | AuthenticationContext::Mapping(_)
        | AuthenticationContext::Ec2Credential
        | AuthenticationContext::Totp
        | AuthenticationContext::WasmPlugin { .. } => false,
    }
}

/// Gate D's companion anchor for `ScopeInfo`: same no-wildcard
/// requirement. The classification itself is unused by the matrix
/// below (which sweeps every variant unconditionally and only asserts
/// on whichever cells `new_for_scope` happens to accept) -- this
/// function exists purely so a new `ScopeInfo` variant fails to
/// compile here until a human decides how it fits the matrix.
fn classify_scope_kind(scope: &ScopeInfo) -> &'static str {
    match scope {
        ScopeInfo::Domain(_) => "domain",
        ScopeInfo::Project { .. } => "project",
        ScopeInfo::System(_) => "system",
        ScopeInfo::TrustProject(_) => "trust_project",
        ScopeInfo::Unscoped => "unscoped",
    }
}

/// Gate D (security review V1/V2, issue #981): generated matrix over
/// every (delegating `AuthenticationContext` kind) x (`ScopeInfo`
/// variant) cell, driven end-to-end through `new_for_scope()`.
///
/// Unlike the hand-written seed test above, this does not predict
/// allow/deny per cell -- that table already exists and is exhaustively
/// matched in `SecurityContext::validate_scope_boundaries`
/// (`crates/core-types/src/auth/context/boundaries.rs`). Instead it asserts the
/// *invariant* mechanically, for every cell: whenever `new_for_scope`
/// accepts a delegated context on some scope, the resulting effective
/// roles never exceed the delegation's own role set, regardless of
/// which scope was requested or whether the delegation is restricted
/// or unrestricted. A cell that returns `Err` is not a failure here --
/// reachability is `validate_scope_boundaries`'s concern, not this
/// test's; this loop only ever asserts on cells that succeed, which is
/// exactly the shape the I4 near-miss (`from_security_context` falling
/// through to `ProjectScopePayload`) would have broken.
#[tokio::test]
async fn test_delegation_scope_kind_matrix_roles_never_exceed_delegation() {
    let pid = "pid";
    let allowed_rid = "reader";
    let escalated_rid = "admin";

    // The delegating principal holds BOTH roles on the project; every
    // delegation kind below restricts to just `allowed_rid`. A
    // regression that lets the wider personal assignment leak through
    // on any cell is exactly what this matrix exists to catch.
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock.expect_list_role_assignments().returning(
        move |_e, q: &RoleAssignmentListParameters| {
            let actor = q.user_id.clone().unwrap_or_default();
            Ok(vec![
                assignment_with_role_actor(allowed_rid, &actor),
                assignment_with_role_actor(escalated_rid, &actor),
            ])
        },
    );
    let mut role_mock = MockRoleProvider::default();
    role_mock
        .expect_expand_implied_roles()
        .returning(|_e, _roles| Ok(()));
    let mut trust_mock = MockTrustProvider::default();
    trust_mock
        .expect_validate_trust_delegation_chain()
        .returning(|_e, _trust| Ok(true));
    let mut identity_mock = MockIdentityProvider::default();
    identity_mock.expect_get_user().returning(|_e, id| {
        Ok(Some(
            UserResponseBuilder::default()
                .id(id)
                .domain_id("d1")
                .enabled(true)
                .name(id)
                .build()
                .unwrap(),
        ))
    });
    let state = get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_assignment(assignment_mock)
                .mock_role(role_mock)
                .mock_trust(trust_mock)
                .mock_identity(identity_mock),
        ),
    )
    .await;

    let trust = Trust {
        id: "t1".to_string(),
        trustor_user_id: "trustor".to_string(),
        trustee_user_id: "trustee".to_string(),
        impersonation: false,
        project_id: Some(pid.to_string()),
        expires_at: None,
        deleted_at: None,
        extra: None,
        remaining_uses: None,
        redelegated_trust_id: None,
        redelegation_count: None,
        roles: Some(vec![role_ref(allowed_rid, "reader")]),
    };
    let ac_restricted =
        openstack_keystone_core_types::application_credential::ApplicationCredential {
            id: "ac1".to_string(),
            user_id: "appcred_owner".to_string(),
            project_id: pid.to_string(),
            name: "cred".to_string(),
            description: None,
            roles: vec![role_ref(allowed_rid, "reader")],
            unrestricted: false,
            expires_at: None,
            access_rules: None,
        };
    let ac_unrestricted =
        openstack_keystone_core_types::application_credential::ApplicationCredential {
            unrestricted: true,
            ..ac_restricted.clone()
        };

    // (label, principal user_id, delegation's own role ids, context builder)
    type DelegatingCase<'a> = (
        &'a str,
        &'a str,
        Vec<&'a str>,
        Box<dyn Fn() -> AuthenticationContext>,
    );
    let delegating_cases: Vec<DelegatingCase<'_>> = vec![
        (
            "trust",
            "trustee",
            vec![allowed_rid],
            Box::new({
                let t = trust.clone();
                move || AuthenticationContext::Trust {
                    trust: t.clone(),
                    token: None,
                }
            }),
        ),
        (
            "app_cred_restricted",
            "appcred_owner",
            vec![allowed_rid],
            Box::new({
                let ac = ac_restricted.clone();
                move || AuthenticationContext::ApplicationCredential {
                    application_credential: ac.clone(),
                    token: None,
                }
            }),
        ),
        (
            "app_cred_unrestricted",
            "appcred_owner",
            vec![allowed_rid],
            Box::new({
                let ac = ac_unrestricted.clone();
                move || AuthenticationContext::ApplicationCredential {
                    application_credential: ac.clone(),
                    token: None,
                }
            }),
        ),
        (
            "service_grant",
            "grantor",
            vec![allowed_rid],
            Box::new(|| AuthenticationContext::ServiceGrant {
                grant: make_service_grant("grantor", "pid", &["reader"]),
                actor: openstack_keystone_core_types::auth::ActorInfo {
                    client_id: "cid".into(),
                    spiffe_id: "spiffe://cloud.example/ns/backup/sa/agent".into(),
                },
            }),
        ),
        (
            "on_behalf_of_app_cred",
            "appcred_owner",
            vec![allowed_rid],
            Box::new(|| make_on_behalf_of_ctx(Some("pid"), Some(&["reader"]))),
        ),
    ];

    let scope_kinds: Vec<ScopeInfo> = vec![
        make_domain_scope("d1"),
        make_project_scope(pid),
        ScopeInfo::System("all".to_string()),
        make_trust_scope(
            "trustor",
            "trustee",
            pid,
            Some(vec![role_ref(allowed_rid, "reader")]),
        ),
        ScopeInfo::Unscoped,
    ];
    // Exercise every ScopeInfo variant at least once, so a variant
    // added without a row here is visibly under-covered rather than
    // silently skipped (the classifier above still gates it at
    // compile time regardless).
    assert_eq!(scope_kinds.len(), 5);

    for (label, principal_user_id, delegation_roles, ctx_fn) in &delegating_cases {
        assert!(
            is_delegating_auth_context(&ctx_fn()),
            "case {label} must be classified as delegating for this matrix to mean anything"
        );
        for scope in &scope_kinds {
            let scope_label = classify_scope_kind(scope);
            let ctx = SecurityContextTestingBuilder::default()
                .authentication_context(ctx_fn())
                .principal(make_user_identity(*principal_user_id))
                .build();
            let result = ValidatedSecurityContext::new_for_scope(ctx, scope.clone(), &state).await;
            if let Ok(validated) = result
                && let Some(roles) = validated.0.authorization().unwrap().effective_roles()
            {
                for role in roles {
                    assert!(
                        delegation_roles.contains(&role.id.as_str()),
                        "cell ({label}, {scope_label}): effective role {role:?} exceeds \
                             delegation role set {delegation_roles:?}"
                    );
                }
            }
        }
    }
}

/// Builds a `Config` with a single `[auth_plugin.<name>]` section
/// whose only fields under test are `valid_since` (ADR 0025 §4 "Plugin
/// Version Binding").
pub(super) fn wasm_plugin_config(
    name: &str,
    valid_since: Option<chrono::DateTime<Utc>>,
) -> openstack_keystone_config::Config {
    use config::{Config as RawConfig, File, FileFormat};
    use std::collections::HashMap as StdHashMap;

    #[derive(serde::Deserialize)]
    struct Wrapper {
        auth_plugin: StdHashMap<String, openstack_keystone_config::DynamicPluginConfig>,
    }

    let mut ini = format!(
        "[auth_plugin.{name}]\npath = /dev/null\nsha256 = {}\nmode = full_auth\n",
        "0".repeat(64),
    );
    if let Some(vs) = valid_since {
        ini.push_str(&format!("valid_since = {}\n", vs.to_rfc3339()));
    }
    let c = RawConfig::builder()
        .add_source(File::from_str(&ini, FileFormat::Ini))
        .build()
        .unwrap();
    let wrapper: Wrapper = c.try_deserialize().unwrap();
    openstack_keystone_config::Config {
        auth_plugin: wrapper.auth_plugin,
        ..Default::default()
    }
}

pub(super) fn wasm_plugin_token(
    plugin_name: &str,
    issued_at: chrono::DateTime<Utc>,
) -> FernetToken {
    FernetToken::Unscoped(openstack_keystone_core_types::token::UnscopedPayload {
        user_id: "uid".to_string(),
        methods: vec![plugin_name.to_string()],
        audit_ids: vec![],
        expires_at: issued_at + chrono::TimeDelta::hours(1),
        issued_at,
        user: None,
    })
}

/// Property-based generalization of the delegation matrix test above (Gate
/// D) for the two properties security-review.md §5.2 / V10 named as still
/// open: *delegation monotonicity* (effective roles never exceed the
/// delegation's own role set, for any live assignment state) and
/// *revocation* (a role removed from live assignments is unusable on the
/// next resolution, regardless of what an earlier resolution against the
/// same delegation returned). Both drive the real `calculate_effective_roles`
/// -- the function I4's bound lives in -- against a synthetic 5-role
/// universe instead of the two hand-picked fixtures the matrix test uses,
/// covering the 2^5 x 2^5 membership space `proptest` explores.
mod delegation_monotonicity_property {
    use std::collections::HashSet;

    use openstack_keystone_core_types::application_credential::ApplicationCredential;
    use proptest::prelude::*;
    use proptest::test_runner::TestCaseError;

    use super::*;

    const ROLE_UNIVERSE: [&str; 5] = ["r0", "r1", "r2", "r3", "r4"];

    fn role_membership_strategy() -> impl Strategy<Value = Vec<bool>> {
        prop::collection::vec(any::<bool>(), ROLE_UNIVERSE.len())
    }

    fn ids_from_membership(membership: &[bool]) -> Vec<String> {
        ROLE_UNIVERSE
            .iter()
            .zip(membership)
            .filter(|(_, present)| **present)
            .map(|(id, _)| (*id).to_string())
            .collect()
    }

    fn rt() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("current-thread runtime")
    }

    async fn effective_appcred_roles(
        delegation_role_ids: &[String],
        assignment_role_ids: &[String],
    ) -> Result<Vec<RoleRef>, AuthenticationError> {
        let uid = "uid";
        let pid = "pid";
        let assignments: Vec<Assignment> = assignment_role_ids
            .iter()
            .map(|rid| assignment_with_role_actor(rid.clone(), uid))
            .collect();
        let mut assignment_mock = MockAssignmentProvider::default();
        assignment_mock
            .expect_list_role_assignments()
            .returning(move |_e, _q| Ok(assignments.clone()));
        let ac = ApplicationCredential {
            id: "ac1".to_string(),
            user_id: uid.to_string(),
            project_id: pid.to_string(),
            name: "cred".to_string(),
            description: None,
            roles: delegation_role_ids
                .iter()
                .map(|rid| role_ref(rid.clone(), rid.clone()))
                .collect(),
            unrestricted: false,
            expires_at: None,
            access_rules: None,
        };
        let ctx = SecurityContextTestingBuilder::default()
            .authentication_context(AuthenticationContext::ApplicationCredential {
                application_credential: ac,
                token: None,
            })
            .principal(make_user_identity(uid))
            .build();
        let state = get_mocked_state(
            None,
            Some(Provider::mocked_builder().mock_assignment(assignment_mock)),
        )
        .await;
        let scope = make_project_scope(pid);
        calculate_effective_roles(&state, &ctx, &scope).await
    }

    async fn effective_trust_roles(
        delegation_role_ids: &[String],
        assignment_role_ids: &[String],
    ) -> Result<Vec<RoleRef>, AuthenticationError> {
        let trustor = "trustor";
        let pid = "pid";
        let assignments: Vec<Assignment> = assignment_role_ids
            .iter()
            .map(|rid| assignment_with_role_actor(rid.clone(), trustor))
            .collect();
        let mut assignment_mock = MockAssignmentProvider::default();
        assignment_mock
            .expect_list_role_assignments()
            .returning(move |_e, _q| Ok(assignments.clone()));
        let mut role_mock = MockRoleProvider::default();
        role_mock
            .expect_expand_implied_roles()
            .returning(|_e, _roles| Ok(()));
        let ctx = SecurityContextTestingBuilder::default()
            .authentication_context(AuthenticationContext::Password)
            .principal(make_user_identity(trustor))
            .build();
        let trust_roles: Vec<RoleRef> = delegation_role_ids
            .iter()
            .map(|rid| role_ref(rid.clone(), rid.clone()))
            .collect();
        let scope = make_trust_scope(trustor, "trustee", pid, Some(trust_roles));
        let state = get_mocked_state(
            None,
            Some(
                Provider::mocked_builder()
                    .mock_assignment(assignment_mock)
                    .mock_role(role_mock),
            ),
        )
        .await;
        calculate_effective_roles(&state, &ctx, &scope).await
    }

    /// Asserts `result` is exactly `delegation_ids ∩ assignment_ids` --
    /// bounded by the delegation (I4) and still requiring a live assignment
    /// -- or, when that intersection is empty, the "no roles on target"
    /// error `calculate_effective_roles` returns instead of `Ok(vec![])`.
    fn assert_bounded_by_intersection(
        result: Result<Vec<RoleRef>, AuthenticationError>,
        delegation_ids: &[String],
        assignment_ids: &[String],
    ) -> Result<(), TestCaseError> {
        let delegation_set: HashSet<&String> = delegation_ids.iter().collect();
        let assignment_set: HashSet<&String> = assignment_ids.iter().collect();
        let expected: HashSet<&String> = delegation_set
            .intersection(&assignment_set)
            .copied()
            .collect();
        match result {
            Ok(roles) => {
                let got: HashSet<String> = roles.into_iter().map(|r| r.id).collect();
                let got_ref: HashSet<&String> = got.iter().collect();
                prop_assert_eq!(
                    got_ref,
                    expected,
                    "effective roles must be exactly delegation ∩ live assignments"
                );
            }
            Err(AuthenticationError::ActorHasNoRolesOnTarget) => {
                prop_assert!(
                    expected.is_empty(),
                    "denied with no roles, but delegation ∩ assignments was non-empty"
                );
            }
            Err(e) => return Err(TestCaseError::fail(format!("unexpected error: {e:?}"))),
        }
        Ok(())
    }

    /// Trust resolution is all-or-nothing, not an intersection like
    /// app-cred's: `resolve_trust_roles` requires the trustor to currently
    /// hold *every* role the trust declares, and denies entirely (rather
    /// than silently narrowing) if even one is missing
    /// (`auth/roles/delegated.rs`'s `trust_roles.iter().all(...)` check).
    /// So a successful resolution always returns exactly the delegation's
    /// full role set -- still bounded by the delegation (I4), just via a
    /// stricter path than app-cred's filter.
    fn assert_trust_bounded(
        result: Result<Vec<RoleRef>, AuthenticationError>,
        delegation_ids: &[String],
        assignment_ids: &[String],
    ) -> Result<(), TestCaseError> {
        let delegation_set: HashSet<&String> = delegation_ids.iter().collect();
        let assignment_set: HashSet<&String> = assignment_ids.iter().collect();
        let all_present = !delegation_set.is_empty() && delegation_set.is_subset(&assignment_set);
        match result {
            Ok(roles) => {
                let got: HashSet<String> = roles.into_iter().map(|r| r.id).collect();
                let got_ref: HashSet<&String> = got.iter().collect();
                prop_assert!(
                    all_present,
                    "trust resolution must not succeed unless the trustor currently holds every delegated role"
                );
                prop_assert_eq!(
                    got_ref,
                    delegation_set,
                    "a successful trust resolution must return exactly the delegation's role set"
                );
            }
            Err(AuthenticationError::ActorHasNoRolesOnTarget) => {
                prop_assert!(
                    !all_present,
                    "trust resolution denied even though the trustor currently holds every delegated role"
                );
            }
            Err(e) => return Err(TestCaseError::fail(format!("unexpected error: {e:?}"))),
        }
        Ok(())
    }

    proptest! {
        /// Delegation monotonicity (V10): an application-credential's
        /// effective roles never exceed the credential's own frozen role
        /// set, for any live assignment state -- even one broader than the
        /// delegation. Generalizes
        /// `test_project_scope_appcred_filters_missing_role` above.
        #[test]
        fn app_cred_roles_never_exceed_delegation(
            delegation_membership in role_membership_strategy(),
            assignment_membership in role_membership_strategy(),
        ) {
            let delegation_ids = ids_from_membership(&delegation_membership);
            let assignment_ids = ids_from_membership(&assignment_membership);
            let result = rt().block_on(effective_appcred_roles(&delegation_ids, &assignment_ids));
            assert_bounded_by_intersection(result, &delegation_ids, &assignment_ids)?;
        }

        /// Same property for trust delegation (OSSA-2026-015 class).
        #[test]
        fn trust_roles_never_exceed_delegation(
            delegation_membership in role_membership_strategy(),
            assignment_membership in role_membership_strategy(),
        ) {
            let delegation_ids = ids_from_membership(&delegation_membership);
            let assignment_ids = ids_from_membership(&assignment_membership);
            let result = rt().block_on(effective_trust_roles(&delegation_ids, &assignment_ids));
            assert_trust_bounded(result, &delegation_ids, &assignment_ids)?;
        }

        /// Revocation (V10): a role removed from live assignments between
        /// two resolutions is unusable on the second one, regardless of
        /// what the first resolution (against the wider, pre-revocation
        /// assignment set) returned -- there is no caching of the broader
        /// role set across calls. `after` is constructed as a subset of
        /// `before` by construction (`revoke` can only remove membership,
        /// never add it), modeling "role removed at time T".
        #[test]
        fn app_cred_revoked_role_unusable_after_removal(
            delegation_membership in role_membership_strategy(),
            before_membership in role_membership_strategy(),
            revoke in role_membership_strategy(),
        ) {
            let delegation_ids = ids_from_membership(&delegation_membership);
            let before_ids = ids_from_membership(&before_membership);
            let after_membership: Vec<bool> = before_membership
                .iter()
                .zip(revoke.iter())
                .map(|(&had, &revoked)| had && !revoked)
                .collect();
            let after_ids = ids_from_membership(&after_membership);

            let runtime = rt();
            // T1: resolve against the pre-revocation assignment set.
            let _ = runtime.block_on(effective_appcred_roles(&delegation_ids, &before_ids));
            // T2: resolve again post-revocation -- must never contain a
            // role `revoke` removed from `before`.
            let after_result = runtime.block_on(effective_appcred_roles(&delegation_ids, &after_ids));
            assert_bounded_by_intersection(after_result, &delegation_ids, &after_ids)?;
        }

        /// Same revocation property for trust delegation (trust deletion /
        /// trustor-role-removal mid-token-lifetime).
        #[test]
        fn trust_revoked_role_unusable_after_removal(
            delegation_membership in role_membership_strategy(),
            before_membership in role_membership_strategy(),
            revoke in role_membership_strategy(),
        ) {
            let delegation_ids = ids_from_membership(&delegation_membership);
            let before_ids = ids_from_membership(&before_membership);
            let after_membership: Vec<bool> = before_membership
                .iter()
                .zip(revoke.iter())
                .map(|(&had, &revoked)| had && !revoked)
                .collect();
            let after_ids = ids_from_membership(&after_membership);

            let runtime = rt();
            let _ = runtime.block_on(effective_trust_roles(&delegation_ids, &before_ids));
            let after_result = runtime.block_on(effective_trust_roles(&delegation_ids, &after_ids));
            assert_trust_bounded(after_result, &delegation_ids, &after_ids)?;
        }
    }
}

// --- Service grant (ADR 0036 §5): roles bounded by the grant and the
// grantor's live roles, scope bounded to the grant's project ---

pub(super) fn make_service_grant(
    grantor: &str,
    project_id: &str,
    role_ids: &[&str],
) -> openstack_keystone_core_types::service_grant::ServiceGrant {
    use openstack_keystone_core_types::service_grant::*;
    ServiceGrant {
        id: "gid".into(),
        version: 1,
        domain_id: "d1".into(),
        grantor_user_id: grantor.into(),
        grantee: Grantee::Client {
            client_id: "cid".into(),
            client_domain_id: "d1".into(),
        },
        target: GrantTarget::Project {
            project_id: project_id.into(),
            project_domain_id: "pdid".into(),
        },
        role_ids: role_ids.iter().map(|r| r.to_string()).collect(),
        expires_at: None,
        description: None,
        enabled: true,
        created_at: chrono::Utc::now(),
        last_redeemed_at: None,
        disabled_reason: None,
    }
}

pub(super) fn make_service_grant_ctx(
    grant: openstack_keystone_core_types::service_grant::ServiceGrant,
) -> openstack_keystone_core_types::auth::SecurityContext {
    SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::ServiceGrant {
            grant,
            actor: openstack_keystone_core_types::auth::ActorInfo {
                client_id: "cid".into(),
                spiffe_id: "spiffe://cloud.example/ns/backup/sa/agent".into(),
            },
        })
        .principal(make_user_identity("uid"))
        .build()
}

/// A state where `uid` holds `grantor_roles` on `pid` and no role implies
/// another.
pub(super) async fn service_grant_state(grantor_roles: &'static [&'static str]) -> ServiceState {
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q: &RoleAssignmentListParameters| {
            q.user_id.as_deref() == Some("uid")
                && q.project_id.as_deref() == Some("pid")
                && q.effective == Some(true)
        })
        .returning(move |_e, _q| {
            // Group membership can yield the same role twice.
            Ok(grantor_roles
                .iter()
                .chain(grantor_roles.iter())
                .map(|r| assignment_with_role(*r))
                .collect())
        });
    let mut role_mock = MockRoleProvider::default();
    role_mock
        .expect_expand_implied_roles()
        .returning(|_e, _roles| Ok(()));
    get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_assignment(assignment_mock)
                .mock_role(role_mock),
        ),
    )
    .await
}

#[tokio::test]
async fn test_service_grant_other_scopes_rejected() {
    let state = service_grant_state(&["member"]).await;
    let ctx = make_service_grant_ctx(make_service_grant("uid", "pid", &["member"]));
    for scope in [
        make_project_scope("other"),
        make_domain_scope("d1"),
        ScopeInfo::Unscoped,
    ] {
        assert!(matches!(
            ValidatedSecurityContext::new_for_scope(ctx.clone(), scope, &state).await,
            Err(AuthenticationError::ScopeNotAllowed)
        ));
    }
}

#[tokio::test]
async fn test_service_grant_new_for_scope() {
    let state = service_grant_state(&["member"]).await;
    let ctx = make_service_grant_ctx(make_service_grant("uid", "pid", &["member"]));
    let vsc = ValidatedSecurityContext::new_for_scope(ctx, make_project_scope("pid"), &state)
        .await
        .unwrap();
    let creds = crate::policy::Credentials::try_from(&vsc).unwrap();
    assert!(creds.is_delegated);
    assert_eq!(creds.auth_type, "service_grant");
    assert_eq!(creds.delegated_project_id.as_deref(), Some("pid"));
    assert_eq!(creds.project_id.as_deref(), Some("pid"));
    assert_eq!(creds.service_grant_id.as_deref(), Some("gid"));
    assert_eq!(creds.actor.map(|a| a.client_id).as_deref(), Some("cid"));
}

// --- On-behalf-of (ADR 0036 §6): roles bounded by the subject's own
// delegation and the user's live roles on every hop ---

pub(super) fn make_on_behalf_of_ctx(
    delegated_project_id: Option<&str>,
    delegated_role_ids: Option<&[&str]>,
) -> AuthenticationContext {
    AuthenticationContext::OnBehalfOf {
        actor: openstack_keystone_core_types::auth::ActorInfo {
            client_id: "cid".into(),
            spiffe_id: "spiffe://cloud.example/ns/backup/sa/agent".into(),
        },
        delegated_project_id: delegated_project_id.map(str::to_string),
        delegated_role_ids: delegated_role_ids
            .map(|ids| ids.iter().map(|id| id.to_string()).collect()),
        application_credential_id: delegated_project_id.map(|_| "ac1".to_string()),
        subject_methods: ["password".to_string()].into(),
        auth_time: chrono::Utc::now(),
        root_jti: "root".into(),
        root_exp: None,
    }
}

pub(super) fn on_behalf_of_security_context(
    context: AuthenticationContext,
) -> openstack_keystone_core_types::auth::SecurityContext {
    SecurityContextTestingBuilder::default()
        .authentication_context(context)
        .principal(make_user_identity("uid"))
        .build()
}

#[tokio::test]
async fn test_on_behalf_of_new_for_scope_projects_the_chain() {
    let state = service_grant_state(&["member"]).await;
    let ctx = on_behalf_of_security_context(make_on_behalf_of_ctx(Some("pid"), Some(&["member"])));
    let validated = ValidatedSecurityContext::new_for_scope(ctx, make_project_scope("pid"), &state)
        .await
        .unwrap();
    let creds = crate::policy::Credentials::try_from(&validated).unwrap();
    assert_eq!(creds.auth_type, "on_behalf_of");
    assert_eq!(creds.delegated_project_id.as_deref(), Some("pid"));
    assert_eq!(creds.actor.map(|a| a.client_id), Some("cid".to_string()));

    // The delegated project is the only one reachable.
    let other =
        on_behalf_of_security_context(make_on_behalf_of_ctx(Some("pid"), Some(&["member"])));
    assert!(matches!(
        ValidatedSecurityContext::new_for_scope(other, make_project_scope("other"), &state).await,
        Err(AuthenticationError::ScopeNotAllowed)
    ));
}
