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

use openstack_keystone_core_types::auth::{AuthenticationContext, SecurityContextTestingBuilder};
use openstack_keystone_core_types::identity::UserResponseBuilder;
use openstack_keystone_core_types::trust::Trust;

use crate::assignment::MockAssignmentProvider;
use crate::auth::tests::{assignment_with_role, make_project_scope, make_user_identity, role_ref};
use crate::identity::MockIdentityProvider;
use crate::provider::Provider;
use crate::role::MockRoleProvider;
use crate::tests::get_mocked_state;
use crate::trust::MockTrustProvider;

use crate::auth::*;

// When the trustee's own domain differs from the trustor's domain, the
// trustor's domain enabled-state must be checked, and a disabled
// trustor domain must reject the trust. Catches `delete !` on
// `!trustor_domain_enabled`.
#[tokio::test]
async fn test_new_for_scope_trust_rejected_when_trustor_domain_disabled() {
    use crate::resource::MockResourceProvider;

    let mut trust_mock = MockTrustProvider::default();
    trust_mock
        .expect_validate_trust_delegation_chain()
        .returning(|_e, _trust| Ok(true));
    let mut identity_mock = MockIdentityProvider::default();
    identity_mock.expect_get_user().returning(|_e, id| {
        Ok(Some(
            UserResponseBuilder::default()
                .id(id)
                .domain_id("trustor_domain")
                .enabled(true)
                .name(id)
                .build()
                .unwrap(),
        ))
    });
    let mut resource_mock = MockResourceProvider::default();
    resource_mock
        .expect_get_domain_enabled()
        .withf(|_e, domain_id: &str| domain_id == "trustor_domain")
        .returning(|_e, _domain_id| Ok(false));

    let state = get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_trust(trust_mock)
                .mock_identity(identity_mock)
                .mock_resource(resource_mock),
        ),
    )
    .await;

    // Trustee's own domain ("d1", per `make_user_identity`) differs
    // from the trustor's domain ("trustor_domain"), so the
    // trustor-domain-enabled branch is exercised.
    let trust = Trust {
        id: "t1".to_string(),
        trustor_user_id: "trustor".to_string(),
        trustee_user_id: "trustee".to_string(),
        impersonation: false,
        project_id: Some("pid".to_string()),
        expires_at: None,
        deleted_at: None,
        extra: None,
        remaining_uses: None,
        redelegated_trust_id: None,
        redelegation_count: None,
        roles: None,
    };
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Trust { trust, token: None })
        .principal(make_user_identity("trustee"))
        .build();
    let result =
        ValidatedSecurityContext::new_for_scope(ctx, make_project_scope("pid"), &state).await;
    assert!(matches!(
        result,
        Err(AuthenticationError::TrustorDomainDisabled)
    ));
}

// Companion positive case: same cross-domain setup, but the trustor's
// domain is enabled, so the trust must succeed.
#[tokio::test]
async fn test_new_for_scope_trust_accepted_when_trustor_domain_enabled() {
    use crate::resource::MockResourceProvider;

    let rid = "reader";
    let mut assignment_mock = MockAssignmentProvider::default();
    assignment_mock
        .expect_list_role_assignments()
        .returning(move |_e, _q| Ok(vec![assignment_with_role(rid)]));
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
                .domain_id("trustor_domain")
                .enabled(true)
                .name(id)
                .build()
                .unwrap(),
        ))
    });
    let mut resource_mock = MockResourceProvider::default();
    resource_mock
        .expect_get_domain_enabled()
        .withf(|_e, domain_id: &str| domain_id == "trustor_domain")
        .returning(|_e, _domain_id| Ok(true));

    let state = get_mocked_state(
        None,
        Some(
            Provider::mocked_builder()
                .mock_assignment(assignment_mock)
                .mock_role(role_mock)
                .mock_trust(trust_mock)
                .mock_identity(identity_mock)
                .mock_resource(resource_mock),
        ),
    )
    .await;

    let trust = Trust {
        id: "t1".to_string(),
        trustor_user_id: "trustor".to_string(),
        trustee_user_id: "trustee".to_string(),
        impersonation: false,
        project_id: Some("pid".to_string()),
        expires_at: None,
        deleted_at: None,
        extra: None,
        remaining_uses: None,
        redelegated_trust_id: None,
        redelegation_count: None,
        roles: Some(vec![role_ref(rid, "reader")]),
    };
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Trust { trust, token: None })
        .principal(make_user_identity("trustee"))
        .build();
    let result =
        ValidatedSecurityContext::new_for_scope(ctx, make_project_scope("pid"), &state).await;
    assert!(result.is_ok());
}

// Companion negative case: a trust may reach a plain Project scope only
// for its OWN bound project -- it must not be usable to reach a
// different project by presenting the EC2-redemption shape.
#[tokio::test]
async fn test_new_for_scope_trust_on_foreign_project_rejected() {
    let state = get_mocked_state(None, None).await;
    let trust = Trust {
        id: "t1".to_string(),
        trustor_user_id: "trustor".to_string(),
        trustee_user_id: "trustee".to_string(),
        impersonation: false,
        project_id: Some("own_pid".to_string()),
        expires_at: None,
        deleted_at: None,
        extra: None,
        remaining_uses: None,
        redelegated_trust_id: None,
        redelegation_count: None,
        roles: None,
    };
    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::Trust { trust, token: None })
        .principal(make_user_identity("trustee"))
        .build();
    let result =
        ValidatedSecurityContext::new_for_scope(ctx, make_project_scope("other_pid"), &state).await;
    assert!(matches!(result, Err(AuthenticationError::ScopeNotAllowed)));
}
