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

use openstack_keystone_core_types::assignment::Assignment;
use openstack_keystone_core_types::auth::{
    AuthenticationContext, AuthzInfoBuilder, ScopeInfo, SecurityContextTestingBuilder,
};
use openstack_keystone_core_types::mapping::authorization::Authorization;
use openstack_keystone_core_types::mapping::{MappingContext, VirtualUser};

use crate::assignment::MockAssignmentProvider;
use crate::auth::tests::{
    make_domain_scope, make_project_scope, make_user_identity, role_ref, wasm_plugin_config,
    wasm_plugin_token,
};
use crate::mapping::MockMappingProvider;
use crate::provider::Provider;
use crate::role::MockRoleProvider;
use crate::tests::get_mocked_state;
use openstack_keystone_core_types::role::Role;

use crate::auth::*;

/// A role store in which every role is named by its id.
fn echo_role_store() -> MockRoleProvider {
    let mut mock = MockRoleProvider::default();
    mock.expect_get_role().returning(|_, id| {
        Ok(Some(Role {
            id: id.to_string(),
            name: id.to_string(),
            domain_id: None,
            description: None,
            extra: Default::default(),
            options: Default::default(),
        }))
    });
    mock
}

// --- Mapping: domain scope match returns pre-populated roles ---
#[tokio::test]
async fn test_new_for_scope_mapping_domain_scope_match() {
    let did = "domain-1";
    let vir_id = "vu-1234567890abcdef1234567890abcdef";
    let rid = "admin";
    let roles = vec![role_ref(rid, "admin")];

    let vu = VirtualUser {
        user_id: vir_id.to_string(),
        unique_workload_id: "workload-1".to_string(),
        mapping_id: "map-1".to_string(),
        matched_rule_name: "rule-1".to_string(),
        domain_id: Some(did.to_string()),
        resolved_user_name: "mapped_user".to_string(),
        is_system: false,
        resolved_group_bindings: vec![],
        authorizations: vec![Authorization::Domain {
            domain_id: did.to_string(),
            roles: roles.clone(),
        }],
        ruleset_version: 1,
        enabled: true,
        created_at: 0,
        last_authenticated_at: 0,
    };

    let mut mapping_mock = MockMappingProvider::new();
    mapping_mock
        .expect_get_virtual_user()
        .returning(move |_e, id: &str| {
            if id == vir_id {
                Ok(Some(vu.clone()))
            } else {
                Ok(None)
            }
        });

    let state = get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_role(echo_role_store())
                .mock_mapping(mapping_mock),
        ),
    )
    .await;

    let mc = MappingContext {
        mapping_id: "map-1".to_string(),
        matched_rule_name: "rule-1".to_string(),
        virtual_user_id: vir_id.to_string(),
        is_system: false,
    };

    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Mapping(mc))
        .principal(make_user_identity(vir_id))
        .build();

    let result = ValidatedSecurityContext::new_for_scope(ctx, make_domain_scope(did), &state).await;

    let validated = result.unwrap();
    let eff = validated
        .0
        .authorization()
        .unwrap()
        .effective_roles()
        .unwrap();
    assert_eq!(eff.len(), 1);
    assert_eq!(eff[0].id, rid);
}

// --- Mapping: project scope match returns pre-populated roles ---
#[tokio::test]
async fn test_new_for_scope_mapping_project_scope_match() {
    let pid = "project-1";
    let vir_id = "vu-abcdef1234567890abcdef1234567890";
    let rid = "reader";
    let roles = vec![role_ref(rid, "reader")];

    let vu = VirtualUser {
        user_id: vir_id.to_string(),
        unique_workload_id: "workload-2".to_string(),
        mapping_id: "map-1".to_string(),
        matched_rule_name: "rule-1".to_string(),
        domain_id: Some("d1".to_string()),
        resolved_user_name: "mapped_user".to_string(),
        is_system: false,
        resolved_group_bindings: vec![],
        authorizations: vec![Authorization::Project {
            project_id: pid.to_string(),
            project_domain_id: "d1".to_string(),
            roles: roles.clone(),
        }],
        ruleset_version: 1,
        enabled: true,
        created_at: 0,
        last_authenticated_at: 0,
    };

    let mut mapping_mock = MockMappingProvider::new();
    mapping_mock
        .expect_get_virtual_user()
        .returning(move |_e, id: &str| {
            if id == vir_id {
                Ok(Some(vu.clone()))
            } else {
                Ok(None)
            }
        });

    let state = get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_role(echo_role_store())
                .mock_mapping(mapping_mock),
        ),
    )
    .await;

    let mc = MappingContext {
        mapping_id: "map-1".to_string(),
        matched_rule_name: "rule-1".to_string(),
        virtual_user_id: vir_id.to_string(),
        is_system: false,
    };

    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Mapping(mc))
        .principal(make_user_identity(vir_id))
        .build();

    let result =
        ValidatedSecurityContext::new_for_scope(ctx, make_project_scope(pid), &state).await;

    let validated = result.unwrap();
    let eff = validated
        .0
        .authorization()
        .unwrap()
        .effective_roles()
        .unwrap();
    assert_eq!(eff.len(), 1);
    assert_eq!(eff[0].id, rid);
}

// --- Mapping: system scope match returns pre-populated roles ---
#[tokio::test]
async fn test_new_for_scope_mapping_system_scope_match() {
    let sys = "all";
    let vir_id = "vu-11111111111111111111111111111111";
    let rid = "admin";
    let roles = vec![role_ref(rid, "admin")];

    let vu = VirtualUser {
        user_id: vir_id.to_string(),
        unique_workload_id: "workload-3".to_string(),
        mapping_id: "map-1".to_string(),
        matched_rule_name: "rule-1".to_string(),
        domain_id: None,
        resolved_user_name: "mapped_user".to_string(),
        is_system: false,
        resolved_group_bindings: vec![],
        authorizations: vec![Authorization::System {
            system_id: sys.to_string(),
            roles: roles.clone(),
        }],
        ruleset_version: 1,
        enabled: true,
        created_at: 0,
        last_authenticated_at: 0,
    };

    let mut mapping_mock = MockMappingProvider::new();
    mapping_mock
        .expect_get_virtual_user()
        .returning(move |_e, id: &str| {
            if id == vir_id {
                Ok(Some(vu.clone()))
            } else {
                Ok(None)
            }
        });

    let state = get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_role(echo_role_store())
                .mock_mapping(mapping_mock),
        ),
    )
    .await;

    let mc = MappingContext {
        mapping_id: "map-1".to_string(),
        matched_rule_name: "rule-1".to_string(),
        virtual_user_id: vir_id.to_string(),
        is_system: false,
    };

    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Mapping(mc))
        .principal(make_user_identity(vir_id))
        .build();

    let result =
        ValidatedSecurityContext::new_for_scope(ctx, ScopeInfo::System(sys.to_string()), &state)
            .await;

    let validated = result.unwrap();
    let eff = validated
        .0
        .authorization()
        .unwrap()
        .effective_roles()
        .unwrap();
    assert_eq!(eff.len(), 1);
    assert_eq!(eff[0].id, rid);
}

// --- Mapping: scope mismatch (no matching authorization) fails ---
#[tokio::test]
async fn test_new_for_scope_mapping_scope_mismatch() {
    let vir_id = "vu-aabbccdd11223344aabbccdd11223344";

    let vu = VirtualUser {
        user_id: vir_id.to_string(),
        unique_workload_id: "workload-4".to_string(),
        mapping_id: "map-1".to_string(),
        matched_rule_name: "rule-1".to_string(),
        domain_id: Some("d1".to_string()),
        resolved_user_name: "mapped_user".to_string(),
        is_system: false,
        resolved_group_bindings: vec![],
        // Authorization for a different project, so requested scope won't match
        authorizations: vec![Authorization::Project {
            project_id: "other-project".to_string(),
            project_domain_id: "d1".to_string(),
            roles: vec![role_ref("reader", "reader")],
        }],
        ruleset_version: 1,
        enabled: true,
        created_at: 0,
        last_authenticated_at: 0,
    };

    let mut mapping_mock = MockMappingProvider::new();
    mapping_mock
        .expect_get_virtual_user()
        .returning(move |_e, id: &str| {
            if id == vir_id {
                Ok(Some(vu.clone()))
            } else {
                Ok(None)
            }
        });

    // Assignment fallback is triggered since no matching authorization
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .returning(|_, _| Ok(Vec::<Assignment>::new()));

    let state = get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_mapping(mapping_mock)
                .mock_assignment(assignment_mock),
        ),
    )
    .await;

    let mc = MappingContext {
        mapping_id: "map-1".to_string(),
        matched_rule_name: "rule-1".to_string(),
        virtual_user_id: vir_id.to_string(),
        is_system: false,
    };

    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Mapping(mc))
        .principal(make_user_identity(vir_id))
        .build();

    let result = ValidatedSecurityContext::new_for_scope(
        ctx,
        make_project_scope("requested-project"),
        &state,
    )
    .await;

    assert!(matches!(
        result,
        Err(AuthenticationError::ActorHasNoRolesOnTarget)
    ));
}

// --- Mapping: virtual user not found fails ---
#[tokio::test]
async fn test_new_for_scope_mapping_virtual_user_not_found() {
    let vir_id = "vu-nonexistent0000000000000000000000";

    let mut mapping_mock = MockMappingProvider::new();
    mapping_mock
        .expect_get_virtual_user()
        .returning(move |_e, _| Ok(None::<VirtualUser>));

    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_mapping(mapping_mock)),
    )
    .await;

    let mc = MappingContext {
        mapping_id: "map-1".to_string(),
        matched_rule_name: "rule-1".to_string(),
        virtual_user_id: vir_id.to_string(),
        is_system: false,
    };

    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Mapping(mc))
        .principal(make_user_identity(vir_id))
        .build();

    let result =
        ValidatedSecurityContext::new_for_scope(ctx, make_project_scope("pid"), &state).await;

    assert!(matches!(result, Err(AuthenticationError::Provider { .. })));
}

// --- Mapping: empty authorizations list fails ---
#[tokio::test]
async fn test_new_for_scope_mapping_empty_authorizations() {
    let vir_id = "vu-eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";

    let vu = VirtualUser {
        user_id: vir_id.to_string(),
        unique_workload_id: "workload-5".to_string(),
        mapping_id: "map-1".to_string(),
        matched_rule_name: "rule-1".to_string(),
        domain_id: Some("d1".to_string()),
        resolved_user_name: "mapped_user".to_string(),
        is_system: false,
        resolved_group_bindings: vec![],
        authorizations: vec![],
        ruleset_version: 1,
        enabled: true,
        created_at: 0,
        last_authenticated_at: 0,
    };

    let mut mapping_mock = MockMappingProvider::new();
    mapping_mock
        .expect_get_virtual_user()
        .returning(move |_e, id: &str| {
            if id == vir_id {
                Ok(Some(vu.clone()))
            } else {
                Ok(None)
            }
        });

    // Assignment fallback is triggered since no matching authorization
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .returning(|_, _| Ok(Vec::<Assignment>::new()));

    let state = get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_mapping(mapping_mock)
                .mock_assignment(assignment_mock),
        ),
    )
    .await;

    let mc = MappingContext {
        mapping_id: "map-1".to_string(),
        matched_rule_name: "rule-1".to_string(),
        virtual_user_id: vir_id.to_string(),
        is_system: false,
    };

    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Mapping(mc))
        .principal(make_user_identity(vir_id))
        .build();

    let result =
        ValidatedSecurityContext::new_for_scope(ctx, make_project_scope("pid"), &state).await;

    assert!(matches!(
        result,
        Err(AuthenticationError::ActorHasNoRolesOnTarget)
    ));
}

// --- Mapping: is_system with Unscoped → System("all") scope override ---
#[tokio::test]
async fn test_new_for_scope_mapping_is_system_unscoped_override() {
    let vir_id = "vu-system00000000000000000000000000";
    let rid = "admin";
    let roles = vec![role_ref(rid, "admin")];

    let vu = VirtualUser {
        user_id: vir_id.to_string(),
        unique_workload_id: "workload-sys".to_string(),
        mapping_id: "map-1".to_string(),
        matched_rule_name: "system-rule".to_string(),
        domain_id: None,
        resolved_user_name: "system-user".to_string(),
        is_system: true,
        resolved_group_bindings: vec![],
        authorizations: vec![Authorization::System {
            system_id: "all".to_string(),
            roles: roles.clone(),
        }],
        ruleset_version: 1,
        enabled: true,
        created_at: 0,
        last_authenticated_at: 0,
    };

    let mut mapping_mock = MockMappingProvider::new();
    mapping_mock
        .expect_get_virtual_user()
        .returning(move |_e, id: &str| {
            if id == vir_id {
                Ok(Some(vu.clone()))
            } else {
                Ok(None)
            }
        });

    let state = get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_role(echo_role_store())
                .mock_mapping(mapping_mock),
        ),
    )
    .await;

    let mc = MappingContext {
        mapping_id: "map-1".to_string(),
        matched_rule_name: "system-rule".to_string(),
        virtual_user_id: vir_id.to_string(),
        is_system: true,
    };

    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Mapping(mc))
        .principal(make_user_identity(vir_id))
        .build();

    // Pass Unscoped - is_system should override to System("all")
    let result = ValidatedSecurityContext::new_for_scope(ctx, ScopeInfo::Unscoped, &state).await;

    let validated = result.unwrap();
    // Verify scope was upgraded to System
    assert!(matches!(
        validated.0.authorization().unwrap().scope,
        ScopeInfo::System(ref s) if s == "all"
    ));
    let eff = validated
        .0
        .authorization()
        .unwrap()
        .effective_roles()
        .unwrap();
    assert_eq!(eff.len(), 1);
    assert_eq!(eff[0].id, rid);
}

// --- Mapping: is_system with Unscoped and no matching System authorization
// fails ---
#[tokio::test]
async fn test_new_for_scope_mapping_is_system_no_system_auth() {
    let vir_id = "vu-system00000000000000000000000001";

    let vu = VirtualUser {
        user_id: vir_id.to_string(),
        unique_workload_id: "workload-sys-2".to_string(),
        mapping_id: "map-1".to_string(),
        matched_rule_name: "system-rule".to_string(),
        domain_id: None,
        resolved_user_name: "system-user".to_string(),
        is_system: true,
        resolved_group_bindings: vec![],
        // Authorization for a domain, not system - mismatch after override
        authorizations: vec![Authorization::Domain {
            domain_id: "d1".to_string(),
            roles: vec![role_ref("reader", "reader")],
        }],
        ruleset_version: 1,
        enabled: true,
        created_at: 0,
        last_authenticated_at: 0,
    };

    let mut mapping_mock = MockMappingProvider::new();
    mapping_mock
        .expect_get_virtual_user()
        .returning(move |_e, id: &str| {
            if id == vir_id {
                Ok(Some(vu.clone()))
            } else {
                Ok(None)
            }
        });

    // Assignment fallback is triggered since no System authorization matches
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .returning(|_, _| Ok(Vec::<Assignment>::new()));

    let state = get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_mapping(mapping_mock)
                .mock_assignment(assignment_mock),
        ),
    )
    .await;

    let mc = MappingContext {
        mapping_id: "map-1".to_string(),
        matched_rule_name: "system-rule".to_string(),
        virtual_user_id: vir_id.to_string(),
        is_system: true,
    };

    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Mapping(mc))
        .principal(make_user_identity(vir_id))
        .build();

    // Pass Unscoped - is_system overrides to System, but no system auth matches
    let result = ValidatedSecurityContext::new_for_scope(ctx, ScopeInfo::Unscoped, &state).await;

    assert!(matches!(
        result,
        Err(AuthenticationError::ActorHasNoRolesOnTarget)
    ));
}

// --- Mapping fast path: pre-set project authorization skips storage read ---
#[tokio::test]
async fn test_new_for_scope_mapping_fast_path_project() {
    let pid = "project-1";
    let vir_id = "vu-fast-path-project-0000000000000000";
    let rid = "admin";
    let roles = vec![role_ref(rid, "admin")];

    let authz = AuthzInfoBuilder::default()
        .scope(make_project_scope(pid))
        .roles(roles.clone())
        .build()
        .unwrap();

    let mc = MappingContext {
        mapping_id: "map-1".to_string(),
        matched_rule_name: "rule-1".to_string(),
        virtual_user_id: vir_id.to_string(),
        is_system: false,
    };

    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Mapping(mc))
        .principal(make_user_identity(vir_id))
        .authorization(authz)
        .build();

    // No mock mapping provider — get_virtual_user must NOT be called
    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_role(echo_role_store())),
    )
    .await;

    let result =
        ValidatedSecurityContext::new_for_scope(ctx, make_project_scope(pid), &state).await;

    let validated = result.unwrap();
    let eff = validated
        .0
        .authorization()
        .unwrap()
        .effective_roles()
        .unwrap();
    assert_eq!(eff.len(), 1);
    assert_eq!(eff[0].id, rid);
}

// --- Mapping fast path: is_system upgrade with pre-set system roles skips
// storage read ---
#[tokio::test]
async fn test_new_for_scope_mapping_fast_path_system_unscoped_upgrade() {
    let vir_id = "vu-fast-path-system-0000000000000000";
    let rid = "admin";
    let roles = vec![role_ref(rid, "admin")];

    let authz = AuthzInfoBuilder::default()
        .scope(ScopeInfo::System("all".into()))
        .roles(roles.clone())
        .build()
        .unwrap();

    let mc = MappingContext {
        mapping_id: "map-1".to_string(),
        matched_rule_name: "system-rule".to_string(),
        virtual_user_id: vir_id.to_string(),
        is_system: true,
    };

    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Mapping(mc))
        .principal(make_user_identity(vir_id))
        .authorization(authz)
        .build();

    // No mock mapping provider — get_virtual_user must NOT be called
    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_role(echo_role_store())),
    )
    .await;

    // Pass Unscoped — is_system with pre-set roles should upgrade to
    // System("all") without storage read
    let result = ValidatedSecurityContext::new_for_scope(ctx, ScopeInfo::Unscoped, &state).await;

    let validated = result.unwrap();
    assert!(matches!(
        validated.0.authorization().unwrap().scope,
        ScopeInfo::System(ref s) if s == "all"
    ));
    let eff = validated
        .0
        .authorization()
        .unwrap()
        .effective_roles()
        .unwrap();
    assert_eq!(eff.len(), 1);
    assert_eq!(eff[0].id, rid);
}

// Discriminates `is_system && matches!(scope_clone, ScopeInfo::Unscoped)`
// (the fast-path upgrade guard): `is_system` alone must never upgrade a
// non-Unscoped target scope to System. Catches `&&` -> `||`.
#[tokio::test]
async fn test_new_for_scope_mapping_fast_path_is_system_true_project_not_upgraded() {
    let pid = "project-2";
    let vir_id = "vu-fast-path-system-project-0000000000000000";
    let rid = "member";
    let roles = vec![role_ref(rid, "member")];

    let authz = AuthzInfoBuilder::default()
        .scope(make_project_scope(pid))
        .roles(roles.clone())
        .build()
        .unwrap();

    let mc = MappingContext {
        mapping_id: "map-1".to_string(),
        matched_rule_name: "rule-1".to_string(),
        virtual_user_id: vir_id.to_string(),
        is_system: true,
    };

    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Mapping(mc))
        .principal(make_user_identity(vir_id))
        .authorization(authz)
        .build();

    // No mock mapping provider — get_virtual_user must NOT be called
    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_role(echo_role_store())),
    )
    .await;

    let result =
        ValidatedSecurityContext::new_for_scope(ctx, make_project_scope(pid), &state).await;

    let validated = result.unwrap();
    assert!(matches!(
        validated.0.authorization().unwrap().scope,
        ScopeInfo::Project { .. }
    ));
    let eff = validated
        .0
        .authorization()
        .unwrap()
        .effective_roles()
        .unwrap();
    assert_eq!(eff.len(), 1);
    assert_eq!(eff[0].id, rid);
}

// --- Mapping fast path: pre-set domain roles skip storage read ---
#[tokio::test]
async fn test_new_for_scope_mapping_fast_path_domain() {
    let did = "domain-1";
    let vir_id = "vu-fast-path-domain-0000000000000000";
    let rid = "reader";
    let roles = vec![role_ref(rid, "reader")];

    let authz = AuthzInfoBuilder::default()
        .scope(make_domain_scope(did))
        .roles(roles.clone())
        .build()
        .unwrap();

    let mc = MappingContext {
        mapping_id: "map-1".to_string(),
        matched_rule_name: "rule-1".to_string(),
        virtual_user_id: vir_id.to_string(),
        is_system: false,
    };

    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Mapping(mc))
        .principal(make_user_identity(vir_id))
        .authorization(authz)
        .build();

    // No mock mapping provider — get_virtual_user must NOT be called
    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_role(echo_role_store())),
    )
    .await;

    let result = ValidatedSecurityContext::new_for_scope(ctx, make_domain_scope(did), &state).await;

    let validated = result.unwrap();
    let eff = validated
        .0
        .authorization()
        .unwrap()
        .effective_roles()
        .unwrap();
    assert_eq!(eff.len(), 1);
    assert_eq!(eff[0].id, rid);
}

// --- Mapping slow path: is_system true, unscoped scope, no pre-set auth,
// reads virtual user from storage ---
#[tokio::test]
async fn test_new_for_scope_mapping_slow_path_system_unscoped() {
    let vir_id = "vu-slow-path-system-0000000000000000";
    let rid = "admin";
    let roles = vec![role_ref(rid, "admin")];

    let vu = VirtualUser {
        user_id: vir_id.to_string(),
        unique_workload_id: "workload-sys-slow".to_string(),
        mapping_id: "map-1".to_string(),
        matched_rule_name: "system-rule".to_string(),
        domain_id: None,
        resolved_user_name: "system-user".to_string(),
        is_system: true,
        resolved_group_bindings: vec![],
        authorizations: vec![Authorization::System {
            system_id: "all".to_string(),
            roles: roles.clone(),
        }],
        ruleset_version: 1,
        enabled: true,
        created_at: 0,
        last_authenticated_at: 0,
    };

    let mut mapping_mock = MockMappingProvider::new();
    mapping_mock
        .expect_get_virtual_user()
        .returning(move |_e, id: &str| {
            if id == vir_id {
                Ok(Some(vu.clone()))
            } else {
                Ok(None)
            }
        });

    let state = get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_role(echo_role_store())
                .mock_mapping(mapping_mock),
        ),
    )
    .await;

    let mc = MappingContext {
        mapping_id: "map-1".to_string(),
        matched_rule_name: "system-rule".to_string(),
        virtual_user_id: vir_id.to_string(),
        is_system: true,
    };

    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Mapping(mc))
        .principal(make_user_identity(vir_id))
        .build();

    // No pre-set authorization — slow path with storage read
    let result = ValidatedSecurityContext::new_for_scope(ctx, ScopeInfo::Unscoped, &state).await;

    let validated = result.unwrap();
    assert!(matches!(
        validated.0.authorization().unwrap().scope,
        ScopeInfo::System(ref s) if s == "all"
    ));
    let eff = validated
        .0
        .authorization()
        .unwrap()
        .effective_roles()
        .unwrap();
    assert_eq!(eff.len(), 1);
    assert_eq!(eff[0].id, rid);
}

// Discriminates `is_system && matches!(scope_clone, ScopeInfo::Unscoped)`
// in the no-prepopulated-roles branch: `is_system` alone must not divert
// a Project-scoped request onto the system-upgrade/slow-read path.
// Catches `&&` -> `||`.
#[tokio::test]
async fn test_new_for_scope_mapping_slow_path_is_system_true_project_not_upgraded() {
    let pid = "project-3";
    let vir_id = "vu-slow-path-system-project-0000000000000000";
    let rid = "member";
    let roles = vec![role_ref(rid, "member")];

    let vu = VirtualUser {
        user_id: vir_id.to_string(),
        unique_workload_id: "workload-sys-project-slow".to_string(),
        mapping_id: "map-1".to_string(),
        matched_rule_name: "rule-1".to_string(),
        domain_id: None,
        resolved_user_name: "system-user".to_string(),
        is_system: true,
        resolved_group_bindings: vec![],
        authorizations: vec![Authorization::Project {
            project_id: pid.to_string(),
            project_domain_id: "d1".to_string(),
            roles: roles.clone(),
        }],
        ruleset_version: 1,
        enabled: true,
        created_at: 0,
        last_authenticated_at: 0,
    };

    let mut mapping_mock = MockMappingProvider::new();
    mapping_mock
        .expect_get_virtual_user()
        .returning(move |_e, id: &str| {
            if id == vir_id {
                Ok(Some(vu.clone()))
            } else {
                Ok(None)
            }
        });

    let state = get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_role(echo_role_store())
                .mock_mapping(mapping_mock),
        ),
    )
    .await;

    let mc = MappingContext {
        mapping_id: "map-1".to_string(),
        matched_rule_name: "rule-1".to_string(),
        virtual_user_id: vir_id.to_string(),
        is_system: true,
    };

    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Mapping(mc))
        .principal(make_user_identity(vir_id))
        .build();

    // No pre-set authorization, target scope is Project (not Unscoped):
    // `is_system` alone must not upgrade this to System scope.
    let result =
        ValidatedSecurityContext::new_for_scope(ctx, make_project_scope(pid), &state).await;

    let validated = result.unwrap();
    assert!(matches!(
        validated.0.authorization().unwrap().scope,
        ScopeInfo::Project { .. }
    ));
    let eff = validated
        .0
        .authorization()
        .unwrap()
        .effective_roles()
        .unwrap();
    assert_eq!(eff.len(), 1);
    assert_eq!(eff[0].id, rid);
}

#[tokio::test]
async fn test_mapping_wasm_plugin_stale_token_is_rejected() {
    use openstack_keystone_core_types::mapping::ruleset::MappingRuleSet;
    use openstack_keystone_core_types::mapping::{DomainResolutionMode, IdentitySource};

    // A `mapping`-mode plugin's version binding is enforced via the same
    // `valid_since` cutoff as `full_auth`, recovering the plugin name
    // from the ruleset's `IdentitySource::WasmPlugin` instead of a
    // token-embedded hash the (unextendable) `FernetToken` can't carry
    // (ADR 0025 §4 "Plugin-version binding for mapping mode").
    let valid_since = Utc::now();
    let issued_at = valid_since - chrono::TimeDelta::seconds(60);

    let ruleset = MappingRuleSet {
        mapping_id: "map-1".to_string(),
        domain_id: Some("d".to_string()),
        source: IdentitySource::WasmPlugin {
            plugin_name: "p".to_string(),
        },
        domain_resolution_mode: DomainResolutionMode::Fixed,
        enabled: true,
        rules: vec![],
        ruleset_version: 1,
    };
    let mut mapping_mock = MockMappingProvider::new();
    mapping_mock
        .expect_get_ruleset()
        .returning(move |_e, id: &str| {
            if id == "map-1" {
                Ok(Some(ruleset.clone()))
            } else {
                Ok(None)
            }
        });

    let state = get_mocked_state(
        Some(wasm_plugin_config("p", Some(valid_since))),
        Some(Provider::mocked_builder().mock_mapping(mapping_mock)),
    )
    .await;

    let mc = MappingContext {
        mapping_id: "map-1".to_string(),
        matched_rule_name: "rule-1".to_string(),
        virtual_user_id: "vu-1".to_string(),
        is_system: false,
    };
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Mapping(mc))
        .principal(make_user_identity("vu-1"))
        .token(wasm_plugin_token("p", issued_at))
        .build();

    let result = ValidatedSecurityContext::new_for_scope(ctx, ScopeInfo::Unscoped, &state).await;
    assert!(matches!(
        result,
        Err(AuthenticationError::PluginVersionMismatch(ref name)) if name == "p"
    ));
}

// Boundary case for the mapping-mode plugin-version-binding check:
// `issued_at == valid_since` must be accepted (the check is
// `issued_at < valid_since`, not `<=`). Catches `<` -> `<=`.
#[tokio::test]
async fn test_mapping_wasm_plugin_token_issued_exactly_at_cutoff_is_accepted() {
    use openstack_keystone_core_types::mapping::ruleset::MappingRuleSet;
    use openstack_keystone_core_types::mapping::{DomainResolutionMode, IdentitySource};

    let valid_since = Utc::now();

    let ruleset = MappingRuleSet {
        mapping_id: "map-1".to_string(),
        domain_id: Some("d".to_string()),
        source: IdentitySource::WasmPlugin {
            plugin_name: "p".to_string(),
        },
        domain_resolution_mode: DomainResolutionMode::Fixed,
        enabled: true,
        rules: vec![],
        ruleset_version: 1,
    };
    let mut mapping_mock = MockMappingProvider::new();
    mapping_mock
        .expect_get_ruleset()
        .returning(move |_e, id: &str| {
            if id == "map-1" {
                Ok(Some(ruleset.clone()))
            } else {
                Ok(None)
            }
        });

    let state = get_mocked_state(
        Some(wasm_plugin_config("p", Some(valid_since))),
        Some(Provider::mocked_builder().mock_mapping(mapping_mock)),
    )
    .await;

    let mc = MappingContext {
        mapping_id: "map-1".to_string(),
        matched_rule_name: "rule-1".to_string(),
        virtual_user_id: "vu-1".to_string(),
        is_system: false,
    };
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Mapping(mc))
        .principal(make_user_identity("vu-1"))
        .token(wasm_plugin_token("p", valid_since))
        .build();

    let result = ValidatedSecurityContext::new_for_scope(ctx, ScopeInfo::Unscoped, &state).await;
    assert!(result.is_ok());
}

// --- Mapping: roles never follow the context onto another scope ---

fn mapping_context_with_project_roles(
    virtual_user_id: &str,
    is_system: bool,
    project_id: &str,
) -> SecurityContext {
    SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Mapping(MappingContext {
            mapping_id: "map-1".to_string(),
            matched_rule_name: "rule-1".to_string(),
            virtual_user_id: virtual_user_id.to_string(),
            is_system,
        }))
        .principal(make_user_identity(virtual_user_id))
        .authorization(
            AuthzInfoBuilder::default()
                .scope(make_project_scope(project_id))
                .roles(vec![role_ref("admin", "admin")])
                .build()
                .unwrap(),
        )
        .build()
}

/// State whose virtual user holds `authorizations` and no role assignments.
async fn mapping_state(virtual_user_id: &str, authorizations: Vec<Authorization>) -> ServiceState {
    let vu = VirtualUser {
        user_id: virtual_user_id.to_string(),
        unique_workload_id: "workload".to_string(),
        mapping_id: "map-1".to_string(),
        matched_rule_name: "rule-1".to_string(),
        domain_id: Some("d1".to_string()),
        resolved_user_name: "mapped_user".to_string(),
        is_system: false,
        resolved_group_bindings: vec![],
        authorizations,
        ruleset_version: 1,
        enabled: true,
        created_at: 0,
        last_authenticated_at: 0,
    };
    let mut mapping_mock = MockMappingProvider::new();
    mapping_mock
        .expect_get_virtual_user()
        .returning(move |_e, _id| Ok(Some(vu.clone())));
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .returning(|_, _| Ok(Vec::<Assignment>::new()));
    get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_role(echo_role_store())
                .mock_mapping(mapping_mock)
                .mock_assignment(assignment_mock),
        ),
    )
    .await
}

fn project_authorization(project_id: &str, role: &str) -> Authorization {
    Authorization::Project {
        project_id: project_id.to_string(),
        project_domain_id: "d1".to_string(),
        roles: vec![role_ref(role, role)],
    }
}

fn effective_role_ids(vsc: &ValidatedSecurityContext) -> Vec<String> {
    vsc.authorization()
        .and_then(|authz| authz.effective_roles())
        .unwrap_or_default()
        .iter()
        .map(|role| role.id.clone())
        .collect()
}

#[tokio::test]
async fn test_new_for_scope_mapping_roles_do_not_follow_to_other_project() {
    let vu = "vu-other-scope";
    let ctx = mapping_context_with_project_roles(vu, false, "project-a");
    let state = mapping_state(vu, vec![project_authorization("project-a", "admin")]).await;

    let result =
        ValidatedSecurityContext::new_for_scope(ctx, make_project_scope("project-b"), &state).await;

    assert!(
        matches!(result, Err(AuthenticationError::ActorHasNoRolesOnTarget)),
        "got {result:?}"
    );
}

/// The `issue_token_context` sequence: set the scope, then validate.
#[tokio::test]
async fn test_new_for_scope_stored_mapping_roles_do_not_follow_to_other_project() {
    let vu = "vu-other-scope-stored";
    let mut ctx = mapping_context_with_project_roles(vu, false, "project-a");
    let state = mapping_state(vu, vec![project_authorization("project-a", "admin")]).await;
    ctx.set_authorization_scope(make_project_scope("project-b"))
        .unwrap();

    let result = ValidatedSecurityContext::new_for_scope_stored(ctx, &state).await;

    assert!(
        matches!(result, Err(AuthenticationError::ActorHasNoRolesOnTarget)),
        "got {result:?}"
    );
}

#[tokio::test]
async fn test_new_for_scope_mapping_other_authorization_gets_its_own_roles() {
    let vu = "vu-second-authorization";
    let ctx = mapping_context_with_project_roles(vu, false, "project-a");
    let state = mapping_state(
        vu,
        vec![
            project_authorization("project-a", "admin"),
            project_authorization("project-b", "reader"),
        ],
    )
    .await;

    let validated =
        ValidatedSecurityContext::new_for_scope(ctx, make_project_scope("project-b"), &state)
            .await
            .unwrap();

    assert_eq!(effective_role_ids(&validated), vec!["reader".to_string()]);
}

#[tokio::test]
async fn test_new_for_scope_mapping_is_system_does_not_promote_project_roles() {
    let vu = "vu-system-promotion";
    let ctx = mapping_context_with_project_roles(vu, true, "project-a");
    let state = mapping_state(vu, vec![project_authorization("project-a", "admin")]).await;

    let result = ValidatedSecurityContext::new_for_scope(ctx, ScopeInfo::Unscoped, &state).await;

    assert!(
        matches!(result, Err(AuthenticationError::ActorHasNoRolesOnTarget)),
        "got {result:?}"
    );
}

/// Upgrading a stored unscoped context to system scope must not take the
/// roles of the unscoped target along.
#[tokio::test]
async fn test_new_for_scope_stored_mapping_upgrade_does_not_carry_roles() {
    let vu = "vu-stored-upgrade";
    let mut ctx = mapping_context_with_project_roles(vu, true, "project-a");
    ctx.set_authorization(
        AuthzInfoBuilder::default()
            .scope(ScopeInfo::Unscoped)
            .roles(vec![role_ref("admin", "admin")])
            .build()
            .unwrap(),
    );
    let state = mapping_state(vu, vec![project_authorization("project-a", "admin")]).await;

    let result = ValidatedSecurityContext::new_for_scope_stored(ctx, &state).await;

    assert!(
        matches!(result, Err(AuthenticationError::ActorHasNoRolesOnTarget)),
        "got {result:?}"
    );
}

mod roles_for_scope {
    use openstack_keystone_core_types::role::RoleRef;

    use super::super::roles_for_scope;
    use super::*;
    use crate::auth::tests::{make_domain_scope, make_project_scope};

    fn role(id: &str) -> Vec<RoleRef> {
        vec![RoleRef {
            id: id.into(),
            name: None,
            domain_id: None,
        }]
    }

    // The project helper scopes use domain `d1`.
    fn authorizations(project_domain_id: &str) -> Vec<Authorization> {
        vec![
            Authorization::Domain {
                domain_id: "d1".into(),
                roles: role("domain-role"),
            },
            Authorization::Project {
                project_id: "pid".into(),
                project_domain_id: project_domain_id.into(),
                roles: role("project-role"),
            },
            Authorization::System {
                system_id: "all".into(),
                roles: role("system-role"),
            },
        ]
    }

    #[test]
    fn returns_the_roles_of_the_matching_target_only() {
        let all = authorizations("d1");
        let of = |scope: ScopeInfo| roles_for_scope(&all, &scope);
        assert_eq!(of(make_domain_scope("d1")), Some(role("domain-role")));
        assert_eq!(of(make_project_scope("pid")), Some(role("project-role")));
        assert_eq!(
            of(ScopeInfo::System("all".into())),
            Some(role("system-role"))
        );
    }

    #[test]
    fn returns_none_for_other_targets() {
        let all = authorizations("d1");
        let of = |scope: ScopeInfo| roles_for_scope(&all, &scope);
        assert_eq!(of(make_domain_scope("other")), None);
        assert_eq!(of(make_project_scope("other")), None);
        assert_eq!(of(ScopeInfo::System("other".into())), None);
        assert_eq!(of(ScopeInfo::Unscoped), None);
        // Same project id under another domain is another target.
        assert_eq!(
            roles_for_scope(&authorizations("other"), &make_project_scope("pid")),
            None
        );
    }
}
