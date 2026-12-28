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

use openstack_keystone_core_types::assignment::{Assignment, RoleAssignmentListParameters};
use openstack_keystone_core_types::auth::{AuthenticationContext, SecurityContextTestingBuilder};
use openstack_keystone_core_types::role::{RoleRef, RoleRefBuilder};
use openstack_keystone_core_types::token::TokenRestriction;

use crate::assignment::MockAssignmentProvider;
use crate::auth::tests::{
    assignment_with_role, assignment_with_role_actor, make_on_behalf_of_ctx, make_project_scope,
    make_service_grant, make_service_grant_ctx, make_trust_scope, make_user_identity,
    on_behalf_of_security_context, role_ref, service_grant_state,
};
use crate::provider::Provider;
use crate::role::{MockRoleProvider, RoleProviderError};
use crate::tests::get_mocked_state;

use super::*;
use crate::auth::*;

fn role_ref_with_domain(
    id: impl Into<String>,
    name: impl Into<String>,
    domain_id: Option<String>,
) -> RoleRef {
    let mut r = RoleRefBuilder::default().id(id).name(name).build().unwrap();
    r.domain_id = domain_id;
    r
}

#[tokio::test]
async fn test_trust_scope_with_roles() {
    let trustor = "trustor";
    let pid = "pid";
    let rid1 = "rid1";
    let trust_roles = vec![role_ref(rid1, "admin")];
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q: &RoleAssignmentListParameters| {
            q.user_id.as_deref() == Some(trustor)
                && q.project_id.as_deref() == Some(pid)
                && q.effective == Some(true)
        })
        .returning(move |_e, _q| Ok(vec![assignment_with_role(rid1)]));
    let mut role_mock = MockRoleProvider::default();
    role_mock
        .expect_expand_implied_roles()
        .returning(|_e, _roles| Ok(()));
    let state = get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_assignment(assignment_mock)
                .mock_role(role_mock),
        ),
    )
    .await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity(trustor))
        .build();
    let scope = make_trust_scope(trustor, "trustee", pid, Some(trust_roles));
    let roles = calculate_effective_roles(&state, &ctx, &scope)
        .await
        .unwrap();
    assert_eq!(roles.len(), 1);
    assert_eq!(roles[0].id, rid1);
}

#[tokio::test]
async fn test_trust_scope_without_roles() {
    let trustor = "trustor";
    let pid = "pid";
    let rid1 = "rid1";
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q: &RoleAssignmentListParameters| {
            q.user_id.as_deref() == Some(trustor)
                && q.project_id.as_deref() == Some(pid)
                && q.effective == Some(true)
        })
        .returning(move |_e, _q| Ok(vec![assignment_with_role("rid1")]));
    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_assignment(assignment_mock)),
    )
    .await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity(trustor))
        .build();
    let scope = make_trust_scope(trustor, "trustee", pid, None);
    let roles = calculate_effective_roles(&state, &ctx, &scope)
        .await
        .unwrap();
    assert_eq!(roles.len(), 1);
    assert_eq!(roles[0].id, rid1);
}

#[tokio::test]
async fn test_project_scope_token_restriction_expand_role_ids() {
    let rid1 = "rid1";
    let rid2 = "rid2";
    let tr = TokenRestriction {
        id: "tr1".to_string(),
        domain_id: "d1".to_string(),
        allow_rescope: true,
        allow_renew: false,
        role_ids: vec![rid1.to_string(), rid2.to_string()],
        roles: None,
        project_id: Some("pid".to_string()),
        user_id: Some("uid".to_string()),
    };
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity("uid"))
        .token_restriction(tr)
        .build();
    let mut role_mock = MockRoleProvider::default();
    role_mock
        .expect_expand_implied_roles()
        .withf(move |_e, roles| roles.len() == 2 && roles.iter().any(|r| r.id == rid1))
        .returning(move |_e, roles| {
            for role in roles.iter_mut() {
                if role.id == rid1 {
                    role.name = Some("admin".to_string());
                }
            }
            Ok(())
        });
    let state = get_mocked_state(None, Some(Provider::mocked_builder().mock_role(role_mock))).await;
    let scope = make_project_scope("pid");
    let roles = calculate_effective_roles(&state, &ctx, &scope)
        .await
        .unwrap();
    assert_eq!(roles.len(), 2);
    assert!(roles.iter().any(|r| r.id == rid1));
    assert!(roles.iter().any(|r| r.id == rid2));
}

#[tokio::test]
async fn test_trust_scope_missing_role_error() {
    let trustor = "trustor";
    let pid = "pid";
    let trust_rid = "trust_role";
    let trustor_rid = "other_role";
    let trust_roles = vec![role_ref(trust_rid, "trustadmin")];
    // Trustor has a different role, not the one on the trust
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q: &RoleAssignmentListParameters| {
            q.user_id.as_deref() == Some(trustor)
                && q.project_id.as_deref() == Some(pid)
                && q.effective == Some(true)
        })
        .returning(move |_e, _q| Ok(vec![assignment_with_role(trustor_rid)]));
    let mut role_mock = MockRoleProvider::default();
    role_mock
        .expect_expand_implied_roles()
        .returning(|_e, _roles| Ok(()));
    let state = get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_assignment(assignment_mock)
                .mock_role(role_mock),
        ),
    )
    .await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity(trustor))
        .build();
    let scope = make_trust_scope(trustor, "trustee", pid, Some(trust_roles));
    let result = calculate_effective_roles(&state, &ctx, &scope).await;
    assert!(matches!(
        result,
        Err(AuthenticationError::ActorHasNoRolesOnTarget)
    ));
}

#[tokio::test]
async fn test_trust_scope_filters_domain_roles() {
    let trustor = "trustor";
    let pid = "pid";
    let rid1 = "rid1";
    let rid2 = "rid2";
    let trust_roles = vec![
        role_ref_with_domain(rid1, "admin", None),
        role_ref_with_domain(rid2, "domain_admin", Some("d1".to_string())),
    ];
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q: &RoleAssignmentListParameters| {
            q.user_id.as_deref() == Some(trustor)
                && q.project_id.as_deref() == Some(pid)
                && q.effective == Some(true)
        })
        .returning(move |_e, _q| Ok(vec![assignment_with_role(rid1), assignment_with_role(rid2)]));
    let mut role_mock = MockRoleProvider::default();
    role_mock
        .expect_expand_implied_roles()
        .returning(|_e, _roles| Ok(()));
    let state = get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_assignment(assignment_mock)
                .mock_role(role_mock),
        ),
    )
    .await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity(trustor))
        .build();
    let scope = make_trust_scope(trustor, "trustee", pid, Some(trust_roles));
    let roles = calculate_effective_roles(&state, &ctx, &scope)
        .await
        .unwrap();
    assert_eq!(roles.len(), 1);
    assert_eq!(roles[0].id, rid1);
}

// --- Token restriction: roles: Some(empty) returns empty ---
#[tokio::test]
async fn test_project_scope_token_restriction_empty_roles() {
    let tr = TokenRestriction {
        id: "tr1".to_string(),
        domain_id: "d1".to_string(),
        allow_rescope: true,
        allow_renew: false,
        role_ids: vec!["rid1".to_string()],
        roles: Some(Vec::new()),
        project_id: Some("pid".to_string()),
        user_id: Some("uid".to_string()),
    };
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity("uid"))
        .token_restriction(tr)
        .build();
    let state = get_mocked_state(None, None).await;
    let scope = make_project_scope("pid");
    let result = calculate_effective_roles(&state, &ctx, &scope).await;
    assert!(matches!(
        result,
        Err(AuthenticationError::ActorHasNoRolesOnTarget)
    ));
}

// --- Trust scope: expand_implied_roles adds an implied role, trustor has it
// ---
#[tokio::test]
async fn test_trust_scope_implied_role_expansion() {
    let trustor = "trustor";
    let pid = "pid";
    let base_rid = "base_role";
    let implied_rid = "implied_role";
    let trust_roles = vec![role_ref(base_rid, "base")];
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q: &RoleAssignmentListParameters| {
            q.user_id.as_deref() == Some(trustor)
                && q.project_id.as_deref() == Some(pid)
                && q.effective == Some(true)
        })
        .returning(move |_e, _q| {
            Ok(vec![
                assignment_with_role_actor(base_rid, trustor),
                assignment_with_role_actor(implied_rid, trustor),
            ])
        });
    let mut role_mock = MockRoleProvider::default();
    role_mock
        .expect_expand_implied_roles()
        .returning(move |_e, roles| {
            roles.push(role_ref(implied_rid, "implied"));
            Ok(())
        });
    let state = get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_assignment(assignment_mock)
                .mock_role(role_mock),
        ),
    )
    .await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity(trustor))
        .build();
    let scope = make_trust_scope(trustor, "trustee", pid, Some(trust_roles));
    let roles = calculate_effective_roles(&state, &ctx, &scope)
        .await
        .unwrap();
    assert_eq!(roles.len(), 2);
    assert!(roles.iter().any(|r| r.id == base_rid));
    assert!(roles.iter().any(|r| r.id == implied_rid));
}

// --- Provider error: trust scope list_role_assignments ---
#[tokio::test]
async fn test_trust_scope_provider_error() {
    let trustor = "trustor";
    let pid = "pid";
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q: &RoleAssignmentListParameters| {
            q.user_id.as_deref() == Some(trustor)
                && q.project_id.as_deref() == Some(pid)
                && q.effective == Some(true)
        })
        .returning(move |_e, _q| Err(AssignmentProviderError::Driver("db down".into())));
    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_assignment(assignment_mock)),
    )
    .await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity(trustor))
        .build();
    let scope = make_trust_scope(trustor, "trustee", pid, None);
    let result = calculate_effective_roles(&state, &ctx, &scope).await;
    assert!(matches!(result, Err(AuthenticationError::Provider { .. })));
}

// --- Provider error: trust expand_implied_roles ---
#[tokio::test]
async fn test_trust_scope_expand_implied_error() {
    let trustor = "trustor";
    let pid = "pid";
    let trust_rid = "trust_role";
    let trust_roles = vec![role_ref(trust_rid, "trustadmin")];
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q: &RoleAssignmentListParameters| {
            q.user_id.as_deref() == Some(trustor)
                && q.project_id.as_deref() == Some(pid)
                && q.effective == Some(true)
        })
        .returning(move |_e, _q| Ok(vec![assignment_with_role(trust_rid)]));
    let mut role_mock = MockRoleProvider::default();
    role_mock
        .expect_expand_implied_roles()
        .returning(move |_e, _roles| Err(RoleProviderError::Driver("db down".into())));
    let state = get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_assignment(assignment_mock)
                .mock_role(role_mock),
        ),
    )
    .await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity(trustor))
        .build();
    let scope = make_trust_scope(trustor, "trustee", pid, Some(trust_roles));
    let result = calculate_effective_roles(&state, &ctx, &scope).await;
    assert!(matches!(result, Err(AuthenticationError::Provider { .. })));
}

// --- Provider error: token restriction expand_implied_roles ---
#[tokio::test]
async fn test_project_scope_token_restriction_expand_error() {
    let rid1 = "rid1";
    let tr = TokenRestriction {
        id: "tr1".to_string(),
        domain_id: "d1".to_string(),
        allow_rescope: true,
        allow_renew: false,
        role_ids: vec![rid1.to_string()],
        roles: None,
        project_id: Some("pid".to_string()),
        user_id: Some("uid".to_string()),
    };
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity("uid"))
        .token_restriction(tr)
        .build();
    let mut role_mock = MockRoleProvider::default();
    role_mock
        .expect_expand_implied_roles()
        .returning(move |_e, _roles| Err(RoleProviderError::Driver("db".into())));
    let state = get_mocked_state(None, Some(Provider::mocked_builder().mock_role(role_mock))).await;
    let scope = make_project_scope("pid");
    let result = calculate_effective_roles(&state, &ctx, &scope).await;
    assert!(matches!(result, Err(AuthenticationError::Provider { .. })));
}

// --- Trust: expand adds role trustor does not have, .all() fails ---
#[tokio::test]
async fn test_trust_scope_expand_adds_missing_role() {
    let trustor = "trustor";
    let pid = "pid";
    let base_rid = "base_role";
    let extra_rid = "extra_role";
    let trust_roles = vec![role_ref(base_rid, "base")];
    // Trustor only has base_role, not extra_role
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q: &RoleAssignmentListParameters| {
            q.user_id.as_deref() == Some(trustor)
                && q.project_id.as_deref() == Some(pid)
                && q.effective == Some(true)
        })
        .returning(move |_e, _q| Ok(vec![assignment_with_role_actor(base_rid, trustor)]));
    let mut role_mock = MockRoleProvider::default();
    role_mock
        .expect_expand_implied_roles()
        .returning(move |_e, roles| {
            roles.push(role_ref(extra_rid, "extra"));
            Ok(())
        });
    let state = get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_assignment(assignment_mock)
                .mock_role(role_mock),
        ),
    )
    .await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity(trustor))
        .build();
    let scope = make_trust_scope(trustor, "trustee", pid, Some(trust_roles));
    let result = calculate_effective_roles(&state, &ctx, &scope).await;
    // After expand, trust_roles includes extra_role, but trustor does not have
    // it .all() check fails -> ActorHasNoRolesOnTarget
    assert!(matches!(
        result,
        Err(AuthenticationError::ActorHasNoRolesOnTarget)
    ));
}

// --- Trust: no roles, trustor has no assignments ---
#[tokio::test]
async fn test_trust_scope_no_roles_no_assignments() {
    let trustor = "trustor";
    let pid = "pid";
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q: &RoleAssignmentListParameters| {
            q.user_id.as_deref() == Some(trustor)
                && q.project_id.as_deref() == Some(pid)
                && q.effective == Some(true)
        })
        .returning(move |_e, _q| Ok(Vec::<Assignment>::new()));
    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_assignment(assignment_mock)),
    )
    .await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity(trustor))
        .build();
    let scope = make_trust_scope(trustor, "trustee", pid, None);
    let result = calculate_effective_roles(&state, &ctx, &scope).await;
    assert!(matches!(
        result,
        Err(AuthenticationError::ActorHasNoRolesOnTarget)
    ));
}

// --- Token restriction: role_ids empty, roles Some(roles) falls through ---
#[tokio::test]
async fn test_project_scope_token_restriction_no_role_ids_fallthrough() {
    let uid = "uid";
    let pid = "pid";
    let restriction_roles = vec![role_ref("restricted", "restricted")];
    let tr = TokenRestriction {
        id: "tr1".to_string(),
        domain_id: "d1".to_string(),
        allow_rescope: true,
        allow_renew: false,
        role_ids: Vec::new(),
        roles: Some(restriction_roles.clone()),
        project_id: Some(pid.to_string()),
        user_id: Some(uid.to_string()),
    };
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity(uid))
        .token_restriction(tr)
        .build();
    // role_ids is empty so !restriction.role_ids.is_empty() is false
    // Falls through to assignment lookup which returns empty
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q: &RoleAssignmentListParameters| {
            q.user_id.as_deref() == Some(uid)
                && q.project_id.as_deref() == Some(pid)
                && q.effective == Some(true)
                && q.include_names == Some(true)
        })
        .returning(move |_e, _q| Ok(Vec::<Assignment>::new()));
    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_assignment(assignment_mock)),
    )
    .await;
    let scope = make_project_scope(pid);
    let result = calculate_effective_roles(&state, &ctx, &scope).await;
    assert!(matches!(
        result,
        Err(AuthenticationError::ActorHasNoRolesOnTarget)
    ));
}

#[tokio::test]
async fn test_service_grant_roles_are_grant_intersect_grantor() {
    let state = service_grant_state(&["member", "admin"]).await;
    let ctx = make_service_grant_ctx(make_service_grant("uid", "pid", &["member", "reader"]));
    let roles = calculate_effective_roles(&state, &ctx, &make_project_scope("pid"))
        .await
        .unwrap();
    // `admin` is the grantor's but not delegated; `reader` is delegated but
    // no longer the grantor's.
    assert_eq!(
        roles.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        ["member"]
    );
}

#[tokio::test]
async fn test_service_grant_grantor_lost_all_roles() {
    let state = service_grant_state(&["admin"]).await;
    let ctx = make_service_grant_ctx(make_service_grant("uid", "pid", &["member"]));
    assert!(matches!(
        calculate_effective_roles(&state, &ctx, &make_project_scope("pid")).await,
        Err(AuthenticationError::ActorHasNoRolesOnTarget)
    ));
}

#[tokio::test]
async fn test_on_behalf_of_delegated_roles_are_ceiling_intersect_live() {
    let state = service_grant_state(&["member", "admin"]).await;
    let ctx = on_behalf_of_security_context(make_on_behalf_of_ctx(
        Some("pid"),
        Some(&["member", "reader"]),
    ));
    let roles = calculate_effective_roles(&state, &ctx, &make_project_scope("pid"))
        .await
        .unwrap();
    // `admin` is live but outside the credential; `reader` is in the
    // credential but no longer held.
    assert_eq!(
        roles.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
        ["member"]
    );
}

#[tokio::test]
async fn test_on_behalf_of_delegated_user_lost_all_roles() {
    let state = service_grant_state(&["admin"]).await;
    let ctx = on_behalf_of_security_context(make_on_behalf_of_ctx(Some("pid"), Some(&["member"])));
    assert!(matches!(
        calculate_effective_roles(&state, &ctx, &make_project_scope("pid")).await,
        Err(AuthenticationError::ActorHasNoRolesOnTarget)
    ));
}

#[tokio::test]
async fn test_on_behalf_of_plain_subject_has_the_live_roles() {
    let state = service_grant_state(&["member", "admin"]).await;
    let ctx = on_behalf_of_security_context(make_on_behalf_of_ctx(None, None));
    let mut roles: Vec<String> =
        calculate_effective_roles(&state, &ctx, &make_project_scope("pid"))
            .await
            .unwrap()
            .into_iter()
            .map(|r| r.id)
            .collect();
    roles.sort();
    roles.dedup();
    assert_eq!(roles, ["admin", "member"]);
}
