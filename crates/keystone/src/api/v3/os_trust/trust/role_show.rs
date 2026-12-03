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

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use openstack_keystone_core::auth::ExecutionContext;
use openstack_keystone_core::policy::policy_object;

use openstack_keystone_api_types::v3::role::RoleRef;
use openstack_keystone_api_types::v3::trust::TrustRoleResponse;

use crate::api::auth::Auth;
use crate::api::error::KeystoneApiError;
use crate::keystone::ServiceState;

/// Show (or check, with `HEAD`) a role delegated by a trust.
///
/// Authorized with the `identity/trust/show` policy, like the trust itself.
#[utoipa::path(
    get,
    path = "/{trust_id}/roles/{role_id}",
    description = "Get a role delegated by the trust",
    params(),
    responses(
        (status = OK, description = "Delegated role", body = TrustRoleResponse),
        (status = 404, description = "Trust or role not found", example = json!(KeystoneApiError::NotFound{resource: "role".into(), identifier: "id = 1".into()}))
    ),
    tag="OS-TRUST"
)]
#[tracing::instrument(name = "api::trust_role_show", level = "debug", skip(state))]
pub(super) async fn show(
    Auth(user_auth): Auth,
    Path((trust_id, role_id)): Path<(String, String)>,
    State(state): State<ServiceState>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    let current = state
        .provider
        .get_trust_provider()
        .get_trust(&ExecutionContext::from_auth(&state, &user_auth), &trust_id)
        .await?;

    // Like the trust itself, a missing trust is reported as 404 before the
    // policy runs.
    let trust = current.ok_or_else(|| KeystoneApiError::NotFound {
        resource: "trust".into(),
        identifier: trust_id,
    })?;

    state
        .policy_enforcer
        .enforce_serialized(
            "identity/trust/show",
            &user_auth,
            &serde_json::Value::Null,
            Some(&policy_object!({"trust": trust})),
        )
        .await?;

    let role = trust
        .roles
        .unwrap_or_default()
        .into_iter()
        .find(|role| role.id == role_id)
        .ok_or_else(|| KeystoneApiError::NotFound {
            resource: "role".into(),
            identifier: role_id,
        })?;

    Ok((
        StatusCode::OK,
        Json(TrustRoleResponse {
            role: RoleRef::from(role).with_links(),
        }),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    use tower_http::trace::TraceLayer;

    use openstack_keystone_api_types::v3::trust::TrustRoleResponse;
    use openstack_keystone_core_types::role::RoleRef;
    use openstack_keystone_core_types::trust::TrustBuilder;

    use super::super::openapi_router;
    use crate::api::tests::{get_mocked_state, test_fixture_scoped};
    use crate::provider::Provider;
    use crate::trust::MockTrustProvider;

    fn trust_mock() -> MockTrustProvider {
        let mut trust_mock = MockTrustProvider::default();
        trust_mock
            .expect_get_trust()
            .withf(|_, id: &'_ str| id == "foo")
            .returning(|_, _| {
                Ok(Some(
                    TrustBuilder::default()
                        .id("foo")
                        .trustor_user_id("trustor")
                        .trustee_user_id("trustee")
                        .impersonation(false)
                        .roles(vec![RoleRef {
                            domain_id: None,
                            id: "rid".into(),
                            name: Some("rname".into()),
                        }])
                        .build()
                        .unwrap(),
                ))
            });
        trust_mock
    }

    async fn request(uri: &str, allowed: bool, authenticated: bool) -> StatusCode {
        let state = get_mocked_state(
            Provider::mocked_builder().mock_trust(trust_mock()),
            allowed,
            None,
        )
        .await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);
        let mut builder = Request::builder().uri(uri);
        if authenticated {
            builder = builder.extension(test_fixture_scoped());
        }
        api.as_service()
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap()
            .status()
    }

    #[tokio::test]
    async fn test_show_role() {
        let state = get_mocked_state(
            Provider::mocked_builder().mock_trust(trust_mock()),
            true,
            None,
        )
        .await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);
        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .uri("/foo/roles/rid")
                    .extension(test_fixture_scoped())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let res: TrustRoleResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!("rid", res.role.id);
        assert_eq!("/v3/roles/rid", res.role.links.clone().unwrap().self_link);
    }

    #[tokio::test]
    async fn test_show_role_not_delegated() {
        assert_eq!(
            StatusCode::NOT_FOUND,
            request("/foo/roles/other", true, true).await
        );
    }

    #[tokio::test]
    async fn test_show_role_forbidden() {
        assert_eq!(
            StatusCode::FORBIDDEN,
            request("/foo/roles/rid", false, true).await
        );
    }

    #[tokio::test]
    async fn test_show_role_unauthenticated() {
        assert_eq!(
            StatusCode::UNAUTHORIZED,
            request("/foo/roles/rid", true, false).await
        );
    }

    #[tokio::test]
    async fn test_show_roles_policy_input_contract() {
        let (state, policy) = crate::api::tests::get_capturing_state(
            Provider::mocked_builder().mock_trust(trust_mock()),
        )
        .await;
        let mut api = openapi_router().with_state(state);

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .uri("/foo/roles/rid")
                    .extension(test_fixture_scoped())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let calls = policy.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].policy_name, "identity/trust/show");
        crate::api::tests::policy_contract::assert_existing_presence(&calls[0].existing, true);
        crate::api::tests::policy_contract::assert_object_keys(
            calls[0].existing.as_ref().unwrap(),
            &["trust"],
        );
        crate::api::tests::policy_contract::assert_no_secrets(calls[0].existing.as_ref().unwrap());
    }
}
