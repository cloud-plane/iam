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
use openstack_keystone_core_types::auth::{
    AuthenticationContext, AuthzInfoBuilder, ScopeInfo, SecurityContextTestingBuilder,
    TrustProjectInfo,
};
use openstack_keystone_core_types::mapping::MappingContext;
use openstack_keystone_core_types::resource::ProjectRef;
use openstack_keystone_core_types::role::{Role, RoleRef};
use openstack_keystone_core_types::token::TokenRestriction;
use openstack_keystone_core_types::trust::Trust;

use crate::assignment::MockAssignmentProvider;
use crate::auth::tests::{
    assignment_with_role, make_domain_scope, make_project_scope, make_user_identity, role_ref,
};
use crate::provider::Provider;
use crate::role::MockRoleProvider;
use crate::tests::get_mocked_state;

use super::*;
use crate::auth::*;

fn disabled_domain_scope(did: impl Into<String>) -> ScopeInfo {
    ScopeInfo::Domain(openstack_keystone_core_types::resource::DomainRef {
        id: did.into(),
        enabled: false,
        name: "disabled".to_string(),
    })
}

fn disabled_project_scope(pid: impl Into<String>) -> ScopeInfo {
    ScopeInfo::Project {
        project: ProjectRef {
            id: pid.into(),
            domain_id: "d1".to_string(),
            enabled: false,
            name: "p".to_string(),
            is_domain: false,
            parent_id: None,
        },
        project_domain: openstack_keystone_core_types::resource::DomainRef {
            id: "d1".to_string(),
            enabled: true,
            name: "default".to_string(),
        },
    }
}

fn disabled_project_domain_scope(pid: impl Into<String>) -> ScopeInfo {
    ScopeInfo::Project {
        project: ProjectRef {
            id: pid.into(),
            domain_id: "d1".to_string(),
            enabled: true,
            name: "p".to_string(),
            is_domain: false,
            parent_id: None,
        },
        project_domain: openstack_keystone_core_types::resource::DomainRef {
            id: "d1".to_string(),
            enabled: false,
            name: "disabled".to_string(),
        },
    }
}

fn disabled_trust_scope(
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
        project: ProjectRef {
            id: project.to_string(),
            domain_id: "d1".to_string(),
            enabled: false,
            name: "p".to_string(),
            is_domain: false,
            parent_id: None,
        },
        project_domain: openstack_keystone_core_types::resource::DomainRef {
            id: "d1".to_string(),
            enabled: true,
            name: "default".to_string(),
        },
    }))
}

fn disabled_trust_project_domain_scope(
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
        project: ProjectRef {
            id: project.to_string(),
            domain_id: "d1".to_string(),
            enabled: true,
            name: "p".to_string(),
            is_domain: false,
            parent_id: None,
        },
        project_domain: openstack_keystone_core_types::resource::DomainRef {
            id: "d1".to_string(),
            enabled: false,
            name: "disabled".to_string(),
        },
    }))
}

#[tokio::test]
async fn test_unscoped_returns_empty() {
    let state = get_mocked_state(None, None).await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity("uid"))
        .build();
    let scope = ScopeInfo::Unscoped;
    let roles = calculate_effective_roles(&state, &ctx, &scope).await;
    assert_eq!(roles.unwrap(), Vec::<RoleRef>::new());
}

#[tokio::test]
async fn test_project_scope_returns_assignment_roles() {
    let uid = "uid";
    let pid = "pid";
    let rid1 = "rid1";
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
        .returning(move |_e, _q| Ok(vec![assignment_with_role(rid1)]));
    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_assignment(assignment_mock)),
    )
    .await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity(uid))
        .build();
    let scope = make_project_scope(pid);
    let roles = calculate_effective_roles(&state, &ctx, &scope)
        .await
        .unwrap();
    assert_eq!(roles.len(), 1);
    assert_eq!(roles[0].id, rid1);
}

#[tokio::test]
async fn test_domain_scope_returns_assignment_roles() {
    let uid = "uid";
    let did = "did";
    let rid1 = "rid1";
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q: &RoleAssignmentListParameters| {
            q.user_id.as_deref() == Some(uid)
                && q.domain_id.as_deref() == Some(did)
                && q.effective == Some(true)
                && q.include_names == Some(true)
                && q.project_id.is_none()
                && q.system_id.is_none()
        })
        .returning(move |_e, _q| Ok(vec![assignment_with_role(rid1)]));
    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_assignment(assignment_mock)),
    )
    .await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity(uid))
        .build();
    let scope = make_domain_scope(did);
    let roles = calculate_effective_roles(&state, &ctx, &scope)
        .await
        .unwrap();
    assert_eq!(roles.len(), 1);
    assert_eq!(roles[0].id, rid1);
}

#[tokio::test]
async fn test_system_scope_returns_assignment_roles() {
    let uid = "uid";
    let system = "all";
    let rid1 = "rid1";
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q: &RoleAssignmentListParameters| {
            q.user_id.as_deref() == Some(uid)
                && q.system_id.as_deref() == Some(system)
                && q.effective == Some(true)
                && q.include_names == Some(true)
                && q.domain_id.is_none()
                && q.project_id.is_none()
        })
        .returning(move |_e, _q| Ok(vec![assignment_with_role(rid1)]));
    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_assignment(assignment_mock)),
    )
    .await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity(uid))
        .build();
    let scope = ScopeInfo::System(system.to_string());
    let roles = calculate_effective_roles(&state, &ctx, &scope)
        .await
        .unwrap();
    assert_eq!(roles.len(), 1);
    assert_eq!(roles[0].id, rid1);
}

#[tokio::test]
async fn test_project_scope_with_token_restriction() {
    let rid1 = "rid1";
    let restriction_roles = vec![role_ref(rid1, "admin")];
    let tr = TokenRestriction {
        id: "tr1".to_string(),
        domain_id: "d1".to_string(),
        allow_rescope: true,
        allow_renew: false,
        role_ids: vec![rid1.to_string()],
        roles: Some(restriction_roles.clone()),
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
    let roles = calculate_effective_roles(&state, &ctx, &scope)
        .await
        .unwrap();
    assert_eq!(roles, restriction_roles);
}

#[tokio::test]
async fn test_project_scope_appcred_filters_missing_role() {
    let uid = "uid";
    let pid = "pid";
    let admin_rid = "admin";
    let viewer_rid = "viewer";
    let appcred_roles = vec![role_ref(admin_rid, "admin"), role_ref(viewer_rid, "viewer")];
    // User only has admin assigned
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q: &RoleAssignmentListParameters| {
            q.user_id.as_deref() == Some(uid)
                && q.project_id.as_deref() == Some(pid)
                && q.effective == Some(true)
                && q.include_names == Some(true)
        })
        .returning(move |_e, _q| Ok(vec![assignment_with_role(admin_rid)]));
    let ac = openstack_keystone_core_types::application_credential::ApplicationCredential {
        id: "ac1".to_string(),
        user_id: uid.to_string(),
        project_id: pid.to_string(),
        name: "cred".to_string(),
        description: None,
        roles: appcred_roles,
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
    let roles = calculate_effective_roles(&state, &ctx, &scope)
        .await
        .unwrap();
    assert_eq!(roles.len(), 1);
    assert_eq!(roles[0].id, admin_rid);
}

#[tokio::test]
async fn test_domain_scope_empty_assignments_error() {
    let uid = "uid";
    let did = "did";
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q: &RoleAssignmentListParameters| {
            q.user_id.as_deref() == Some(uid)
                && q.domain_id.as_deref() == Some(did)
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
        .principal(make_user_identity(uid))
        .build();
    let scope = make_domain_scope(did);
    let result = calculate_effective_roles(&state, &ctx, &scope).await;
    assert!(matches!(
        result,
        Err(AuthenticationError::ActorHasNoRolesOnTarget)
    ));
}

#[tokio::test]
async fn test_domain_scope_disabled_error() {
    let did = "did";
    let state = get_mocked_state(None, None).await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity("uid"))
        .build();
    let scope = disabled_domain_scope(did);
    let result = calculate_effective_roles(&state, &ctx, &scope).await;
    match result.unwrap_err() {
        //result,
        //Err(AuthenticationError::DomainDisabled(id))
        AuthenticationError::DomainDisabled(id) if id == did => {}
        e => panic!("unexpected error: {:?}", e),
    };
}

#[tokio::test]
async fn test_project_scope_disabled_error() {
    let pid = "pid";
    let state = get_mocked_state(None, None).await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity("uid"))
        .build();
    let scope = disabled_project_scope(pid);
    let result = calculate_effective_roles(&state, &ctx, &scope).await;
    match result.unwrap_err() {
        //result,
        //Err(AuthenticationError::ProjectDisabled(id))
        AuthenticationError::ProjectDisabled(id) if id == pid => {}
        e => panic!("unexpected error: {:?}", e),
    };
}

#[tokio::test]
async fn test_project_scope_disabled_domain_error() {
    let pid = "pid";
    let state = get_mocked_state(None, None).await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity("uid"))
        .build();
    let scope = disabled_project_domain_scope(pid);
    let result = calculate_effective_roles(&state, &ctx, &scope).await;
    match result.unwrap_err() {
        //result,
        //Err(AuthenticationError::DomainDisabled(id))
        AuthenticationError::DomainDisabled(id) if id == "d1" => {}
        e => panic!("unexpected error: {:?}", e),
    };
}

#[tokio::test]
async fn test_trust_scope_disabled_project_error() {
    let state = get_mocked_state(None, None).await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity("trustor"))
        .build();
    let scope = disabled_trust_scope("trustor", "trustee", "pid", None);
    let result = calculate_effective_roles(&state, &ctx, &scope).await;
    match result.unwrap_err() {
        //result,
        //Err(AuthenticationError::ProjectDisabled(id))
        AuthenticationError::ProjectDisabled(id) if id == "pid" => {}
        e => panic!("unexpected error: {:?}", e),
    };
}

#[tokio::test]
async fn test_trust_scope_disabled_domain_error() {
    let state = get_mocked_state(None, None).await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity("trustor"))
        .build();
    let scope = disabled_trust_project_domain_scope("trustor", "trustee", "pid", None);
    let result = calculate_effective_roles(&state, &ctx, &scope).await;
    match result.unwrap_err() {
        // result,
        //Err(AuthenticationError::DomainDisabled(id))
        AuthenticationError::DomainDisabled(id) if id == "d1" => {}
        e => panic!("unexpected error: {:?}", e),
    };
}

// --- Project scope empty assignments error ---
#[tokio::test]
async fn test_project_scope_empty_assignments_error() {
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
        .returning(move |_e, _q| Ok(Vec::<Assignment>::new()));
    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_assignment(assignment_mock)),
    )
    .await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity(uid))
        .build();
    let scope = make_project_scope(pid);
    let result = calculate_effective_roles(&state, &ctx, &scope).await;
    assert!(matches!(
        result,
        Err(AuthenticationError::ActorHasNoRolesOnTarget)
    ));
}

// --- System scope empty assignments error ---
#[tokio::test]
async fn test_system_scope_empty_assignments_error() {
    let uid = "uid";
    let system = "all";
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q: &RoleAssignmentListParameters| {
            q.user_id.as_deref() == Some(uid)
                && q.system_id.as_deref() == Some(system)
                && q.effective == Some(true)
                && q.include_names == Some(true)
        })
        .returning(move |_e, _q| Ok(Vec::<Assignment>::new()));
    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_assignment(assignment_mock)),
    )
    .await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity(uid))
        .build();
    let scope = ScopeInfo::System(system.to_string());
    let result = calculate_effective_roles(&state, &ctx, &scope).await;
    assert!(matches!(
        result,
        Err(AuthenticationError::ActorHasNoRolesOnTarget)
    ));
}

// --- AppCred: all roles pass filter ---
#[tokio::test]
async fn test_project_scope_appcred_all_roles_pass() {
    let uid = "uid";
    let pid = "pid";
    let admin_rid = "admin";
    let viewer_rid = "viewer";
    let appcred_roles = vec![role_ref(admin_rid, "admin"), role_ref(viewer_rid, "viewer")];
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q: &RoleAssignmentListParameters| {
            q.user_id.as_deref() == Some(uid)
                && q.project_id.as_deref() == Some(pid)
                && q.effective == Some(true)
                && q.include_names == Some(true)
        })
        .returning(move |_e, _q| {
            Ok(vec![
                assignment_with_role(admin_rid),
                assignment_with_role(viewer_rid),
            ])
        });
    let ac = openstack_keystone_core_types::application_credential::ApplicationCredential {
        id: "ac1".to_string(),
        user_id: uid.to_string(),
        project_id: pid.to_string(),
        name: "cred".to_string(),
        description: None,
        roles: appcred_roles,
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
    let roles = calculate_effective_roles(&state, &ctx, &scope)
        .await
        .unwrap();
    assert_eq!(roles.len(), 2);
    assert!(roles.iter().any(|r| r.id == admin_rid));
    assert!(roles.iter().any(|r| r.id == viewer_rid));
}

// --- Provider error: domain scope list_role_assignments ---
#[tokio::test]
async fn test_domain_scope_provider_error() {
    let uid = "uid";
    let did = "did";
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q: &RoleAssignmentListParameters| {
            q.user_id.as_deref() == Some(uid)
                && q.domain_id.as_deref() == Some(did)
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
        .principal(make_user_identity(uid))
        .build();
    let scope = make_domain_scope(did);
    let result = calculate_effective_roles(&state, &ctx, &scope).await;
    assert!(matches!(result, Err(AuthenticationError::Provider { .. })));
}

// --- Provider error: project scope list_role_assignments ---
#[tokio::test]
async fn test_project_scope_provider_error() {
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
        .returning(move |_e, _q| Err(AssignmentProviderError::Driver("db down".into())));
    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_assignment(assignment_mock)),
    )
    .await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity(uid))
        .build();
    let scope = make_project_scope(pid);
    let result = calculate_effective_roles(&state, &ctx, &scope).await;
    assert!(matches!(result, Err(AuthenticationError::Provider { .. })));
}

// --- Provider error: system scope list_role_assignments ---
#[tokio::test]
async fn test_system_scope_provider_error() {
    let uid = "uid";
    let system = "all";
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .withf(|_, q: &RoleAssignmentListParameters| {
            q.user_id.as_deref() == Some(uid)
                && q.system_id.as_deref() == Some(system)
                && q.effective == Some(true)
                && q.include_names == Some(true)
        })
        .returning(move |_e, _q| Err(AssignmentProviderError::Driver("db down".into())));
    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_assignment(assignment_mock)),
    )
    .await;
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_user_identity(uid))
        .build();
    let scope = ScopeInfo::System(system.to_string());
    let result = calculate_effective_roles(&state, &ctx, &scope).await;
    assert!(matches!(result, Err(AuthenticationError::Provider { .. })));
}

// --- AppCred: empty roles list returns empty after filter ---
#[tokio::test]
async fn test_project_scope_appcred_empty_roles() {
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
        .returning(move |_e, _q| Ok(vec![assignment_with_role("admin")]));
    let ac = openstack_keystone_core_types::application_credential::ApplicationCredential {
        id: "ac1".to_string(),
        user_id: uid.to_string(),
        project_id: pid.to_string(),
        name: "cred".to_string(),
        description: None,
        roles: Vec::new(),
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
    let result = calculate_effective_roles(&state, &ctx, &scope).await;
    assert!(matches!(
        result,
        Err(AuthenticationError::ActorHasNoRolesOnTarget)
    ));
}

// --- AppCred: all credential roles missing after filter ---
#[tokio::test]
async fn test_project_scope_appcred_all_roles_missing() {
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
        .returning(move |_e, _q| Ok(vec![assignment_with_role("admin")]));
    let ac = openstack_keystone_core_types::application_credential::ApplicationCredential {
        id: "ac1".to_string(),
        user_id: uid.to_string(),
        project_id: pid.to_string(),
        name: "cred".to_string(),
        description: None,
        roles: vec![role_ref("other", "other")],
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
    let result = calculate_effective_roles(&state, &ctx, &scope).await;
    assert!(matches!(
        result,
        Err(AuthenticationError::ActorHasNoRolesOnTarget)
    ));
}

/// The `AuthenticationContext::Admin` fast path in
/// `resolve_system_roles` grants a hardcoded "reader" role set
/// instead of resolving the caller's actual assignments; assert the
/// query sent to `list_roles` actually filters by that name. Catches
/// the `name: Some("reader".into())` field being deleted from the
/// query, which would silently list (and grant) every role instead
/// of just "reader".
#[tokio::test]
async fn test_resolve_system_roles_admin_context_filters_by_reader_role_name() {
    let mut role_mock = MockRoleProvider::default();
    role_mock
        .expect_list_roles()
        .withf(|_e, params: &RoleListParameters| params.name.as_deref() == Some("reader"))
        .returning(|_e, _params| {
            Ok(vec![
                openstack_keystone_core_types::role::RoleBuilder::default()
                    .id("role-1")
                    .name("reader")
                    .build()
                    .unwrap(),
            ])
        });

    let state = get_mocked_state(None, Some(Provider::mocked_builder().mock_role(role_mock))).await;

    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Admin)
        .principal(make_user_identity("uid"))
        .build();

    let roles = resolve_system_roles(&state, &ctx, "all").await.unwrap();
    assert_eq!(roles.len(), 1);
    assert_eq!(roles[0].name.as_deref(), Some("reader"));
}

/// The roles of a mapping rule are written by whoever manages the ruleset:
/// only their ids count.
#[tokio::test]
async fn test_mapping_roles_are_named_by_the_role_store() {
    let mut role_mock = MockRoleProvider::default();
    role_mock.expect_get_role().returning(|_, id| {
        Ok((id != "deleted").then(|| Role {
            id: id.to_string(),
            name: "member".into(),
            domain_id: (id == "of_domain").then(|| "did".to_string()),
            description: None,
            extra: Default::default(),
            options: Default::default(),
        }))
    });
    let state = get_mocked_state(None, Some(Provider::mocked_builder().mock_role(role_mock))).await;
    let scope = make_project_scope("pid");
    let claimed: Vec<RoleRef> = ["rid", "of_domain", "deleted"]
        .into_iter()
        .map(|id| role_ref(id, "admin"))
        .collect();
    let mut authz = AuthzInfoBuilder::default()
        .scope(scope.clone())
        .build()
        .unwrap();
    authz.set_roles(claimed);
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Mapping(MappingContext {
            mapping_id: "mid".into(),
            matched_rule_name: "rule".into(),
            virtual_user_id: "vuid".into(),
            is_system: false,
        }))
        .principal(make_user_identity("vuid"))
        .authorization(authz)
        .build();

    let roles = calculate_effective_roles(&state, &ctx, &scope)
        .await
        .unwrap();

    let named: Vec<_> = roles
        .iter()
        .map(|r| (r.id.as_str(), r.name.as_deref(), r.domain_id.as_deref()))
        .collect();
    assert_eq!(
        named,
        [
            ("rid", Some("member"), None),
            ("of_domain", Some("member"), Some("did")),
        ]
    );
}
