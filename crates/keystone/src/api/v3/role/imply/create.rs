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

//! Create role imply rule.

use crate::api::auth::TargetedAuth;
use crate::api::target::{enforce_at, require_system};
use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use openstack_keystone_core::policy_grants::Place;

use openstack_keystone_api_types::v3::role::RoleImplyResponse;

use crate::api::error::KeystoneApiError;
use crate::keystone::ServiceState;
use openstack_keystone_core::auth::ExecutionContext;

/// Create a role imply rule.
#[utoipa::path(
    put,
    path = "/{prior_role_id}/implies/{implied_role_id}",
    operation_id = "/roles/prior_role/implies/implied_role:put",
    params(
        ("prior_role_id" = String, Path, description = "The prior role ID."),
        ("implied_role_id" = String, Path, description = "The implied role ID.")
    ),
    responses(
        (status = CREATED, description = "Role imply rule created.", body = RoleImplyResponse),
        (status = 404, description = "Role not found", example = json!({"error": "Not Found"})),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden")
    ),
    security(("x-auth" = [])),
    tag = "roles"
)]
#[tracing::instrument(
    name = "api::role_imply_create",
    level = "debug",
    skip(state, user_auth),
    err(Debug)
)]
pub(super) async fn create(
    TargetedAuth {
        subject: user_auth,
        target,
    }: TargetedAuth,
    Path((prior_role_id, implied_role_id)): Path<(String, String)>,
    State(state): State<ServiceState>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    // Policy enforcement first
    require_system(target.as_ref())?;
    enforce_at(
        &state,
        &user_auth,
        &[Place::System],
        "identity/role/imply_rule/create",
        serde_json::json!({
            "role_imply_rule": {
                "prior_role_id": prior_role_id,
                "implied_role_id": implied_role_id
            }
        }),
        None,
    )
    .await?;

    // Create the imply rule
    let role_imply = state
        .provider
        .get_role_provider()
        .create_role_imply_rule(
            &ExecutionContext::from_auth(&state, &user_auth),
            &prior_role_id,
            &implied_role_id,
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(RoleImplyResponse {
            role_inference: role_imply.into(),
        }),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use crate::api::target::testing::{scopeless_state, send, system_only};
    use crate::assignment::MockAssignmentProvider;
    use crate::resource::MockResourceProvider;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    use tower_http::trace::TraceLayer;

    use openstack_keystone_core_types::role::{RoleImplyBuilder, RoleRefBuilder};

    use crate::api::tests::{get_mocked_state, test_fixture_scoped};
    use crate::api::v3::role::openapi_router;
    use crate::api::v3::role::types::RoleImplyResponse;
    use crate::provider::Provider;
    use crate::role::MockRoleProvider;

    #[tokio::test]
    async fn test_create_success() {
        let mut role_mock = MockRoleProvider::default();
        role_mock
            .expect_create_role_imply_rule()
            .withf(|_, prior: &str, implied: &str| prior == "prior_id" && implied == "implied_id")
            .returning(|_, _, _| {
                Ok(RoleImplyBuilder::default()
                    .prior_role(
                        RoleRefBuilder::default()
                            .id("prior_id")
                            .name("Prior")
                            .build()
                            .unwrap(),
                    )
                    .implied_role(
                        RoleRefBuilder::default()
                            .id("implied_id")
                            .name("Implied")
                            .build()
                            .unwrap(),
                    )
                    .build()
                    .unwrap())
            });

        let vsc = test_fixture_scoped();
        let state =
            get_mocked_state(Provider::mocked_builder().mock_role(role_mock), true, None).await;

        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/prior_id/implies/implied_id")
                    .extension(vsc)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::CREATED);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let res: RoleImplyResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(res.role_inference.prior_role.id, "prior_id");
        assert_eq!(res.role_inference.implies.id, "implied_id");
    }

    #[tokio::test]
    async fn test_create_forbidden() {
        let mut role_mock = MockRoleProvider::default();
        role_mock
            .expect_create_role_imply_rule()
            .returning(|_, _, _| {
                Ok(RoleImplyBuilder::default()
                    .prior_role(
                        RoleRefBuilder::default()
                            .id("prior_id")
                            .name("Prior")
                            .build()
                            .unwrap(),
                    )
                    .implied_role(
                        RoleRefBuilder::default()
                            .id("implied_id")
                            .name("Implied")
                            .build()
                            .unwrap(),
                    )
                    .build()
                    .unwrap())
            });

        let vsc = test_fixture_scoped();
        let state =
            get_mocked_state(Provider::mocked_builder().mock_role(role_mock), false, None).await;

        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/prior_id/implies/implied_id")
                    .extension(vsc)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_create_unauthorized() {
        let state = get_mocked_state(Provider::mocked_builder(), true, None).await;

        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/prior_id/implies/implied_id")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    async fn create_scopeless(
        target: Option<&str>,
        creations: usize,
    ) -> (StatusCode, Vec<serde_json::Value>) {
        let mut role_mock = MockRoleProvider::default();
        role_mock
            .expect_create_role_imply_rule()
            .times(creations)
            .returning(|_, _, _| {
                let role = |id: &str| RoleRefBuilder::default().id(id).build().unwrap();
                Ok(RoleImplyBuilder::default()
                    .prior_role(role("r1"))
                    .implied_role(role("r2"))
                    .build()
                    .unwrap())
            });
        let (state, seen) = scopeless_state(
            Provider::mocked_builder().mock_role(role_mock),
            MockAssignmentProvider::default(),
            MockResourceProvider::default(),
            1,
            true,
        )
        .await;
        let router = axum::Router::from(openapi_router().with_state(state));
        let status = send(router, "PUT", "/r1/implies/r2", target, None).await;
        let seen = seen.lock().unwrap().clone();
        (status, seen)
    }

    // Imply rules are global: only system roles can allow one.
    #[tokio::test]
    async fn test_create_reads_system_roles_only() {
        for target in [None, Some("system-scope=\"all\"")] {
            assert_eq!(
                create_scopeless(target, 1).await,
                (StatusCode::CREATED, vec![system_only()]),
                "{target:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_create_target_below_system_refused() {
        for target in ["domain=\"d1\"", "project=\"p1\""] {
            assert_eq!(
                create_scopeless(Some(target), 0).await,
                (StatusCode::BAD_REQUEST, vec![]),
                "{target}"
            );
        }
    }
}
