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
//! User: create.

use axum::{
    Json,
    extract::{OriginalUri, State},
    http::StatusCode,
    response::IntoResponse,
};
use openstack_keystone_core::policy_grants::Place;
use validator::Validate;

use super::types::{User, UserCreateRequest, UserResponse};
use crate::api::auth::TargetedAuth;
use crate::api::common::with_self_link;
use crate::api::error::KeystoneApiError;
use crate::api::target::enforce_placed;
use crate::keystone::ServiceState;
use openstack_keystone_core::auth::{ExecutionContext, scope_domain_id};
use openstack_keystone_core_types::auth::RequestTarget;

/// Create user
#[utoipa::path(
    post,
    path = "/",
    description = "Create new user",
    responses(
        (status = CREATED, description = "New user", body = UserResponse),
    ),
    tag="users"
)]
#[tracing::instrument(name = "api::create_user", level = "debug", skip(state))]
pub(super) async fn create(
    TargetedAuth {
        subject: user_auth,
        target,
    }: TargetedAuth,
    OriginalUri(original_url): OriginalUri,
    State(state): State<ServiceState>,
    Json(mut req): Json<UserCreateRequest>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    req.validate()?;

    // The new user says where it sits, a targeted domain stands in for a
    // missing `domain_id`. Otherwise the header may only agree.
    if req.user.domain_id.is_none()
        && let Some(RequestTarget::Domain(id)) = &target
    {
        req.user.domain_id = Some(id.clone());
    }
    let places: Vec<Place> = req
        .user
        .domain_id
        .iter()
        .cloned()
        .map(Place::Domain)
        .collect();
    enforce_placed(
        &state,
        &user_auth,
        target.as_ref(),
        &places,
        "identity/user/create",
        serde_json::json!({"user": req.user.to_policy_input()}),
        None,
    )
    .await?;

    let ctx = ExecutionContext::from_auth(&state, &user_auth);
    // A domain or project scope still supplies the domain below.
    if req.user.domain_id.is_none() && scope_domain_id(&ctx).is_none() {
        return Err(KeystoneApiError::BadRequest(
            "domain_id is required without a domain scope".into(),
        ));
    }
    let user = state
        .provider
        .get_identity_provider()
        .create_user(&ctx, req.into())
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(UserResponse {
            user: with_self_link(User::from(user), &original_url),
        }),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use crate::api::target::testing::{scopeless_state, send};
    use crate::assignment::MockAssignmentProvider;
    use crate::resource::MockResourceProvider;
    use std::sync::Arc;

    use axum::{
        body::Body,
        http::{self, Request, StatusCode},
    };
    use cadf::AuditDispatcher;
    use http_body_util::BodyExt;
    use openstack_keystone_config::{Config, ConfigManager};
    use sea_orm::DatabaseConnection;
    use serde_json::{Value, json};
    use tower::ServiceExt;
    use tower_http::trace::TraceLayer;

    use openstack_keystone_core::policy::{PolicyError, PolicyEvaluationResult};
    use openstack_keystone_core_types::identity::*;

    use super::super::openapi_router;
    use crate::api::tests::{get_mocked_state, test_fixture_scoped};
    use crate::api::v3::user::types::{
        UserCreateBuilder as ApiUserCreate, UserCreateRequest, UserResponse as ApiUserResponse,
    };
    use crate::identity::MockIdentityProvider;
    use crate::keystone::{Service, ServiceState};
    use crate::policy::MockPolicy;
    use crate::provider::Provider;

    #[tokio::test]
    async fn test_create() {
        let vsc = test_fixture_scoped();
        let mut identity_mock = MockIdentityProvider::default();
        identity_mock
            .expect_create_user()
            .withf(|_, req: &UserCreate| {
                req.domain_id.as_deref() == Some("domain") && req.name == "name"
            })
            .returning(|_, req| {
                Ok(UserResponseBuilder::default()
                    .id("bar")
                    .domain_id(req.domain_id.clone().unwrap_or_default())
                    .enabled(true)
                    .name(req.name.clone())
                    .build()
                    .unwrap())
            });

        let state = get_mocked_state(
            Provider::mocked_builder().mock_identity(identity_mock),
            true,
            None,
        )
        .await;

        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state.clone());

        let user = UserCreateRequest {
            user: ApiUserCreate::default()
                .domain_id("domain")
                .name("name")
                .build()
                .unwrap(),
        };

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .uri("/")
                    .extension(vsc)
                    .body(Body::from(serde_json::to_string(&user).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::CREATED);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let created_user: ApiUserResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(created_user.user.name, user.user.name);
    }

    async fn get_state_with_policy(
        identity_mock: MockIdentityProvider,
        policy_enforcer_mock: MockPolicy,
    ) -> Result<ServiceState, Box<dyn std::error::Error + Send + Sync>> {
        let provider = Provider::mocked_builder()
            .mock_identity(identity_mock)
            .build()?;
        let service = Service::new(
            ConfigManager::not_watched(Config::default()),
            DatabaseConnection::default(),
            provider,
            Arc::new(policy_enforcer_mock),
            AuditDispatcher::noop(),
            None,
        )
        .await?;
        Ok(Arc::new(service))
    }

    #[tokio::test]
    async fn test_create_policy_input_omits_password()
    -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
        const POLICY_PASSWORD: &str = "CreatePolicyLeak1!";

        let vsc = test_fixture_scoped();
        let identity_mock = MockIdentityProvider::default();

        let mut policy_enforcer_mock = MockPolicy::default();
        policy_enforcer_mock
            .expect_enforce_with_facts()
            .returning(|_, _, _, target, existing| {
                assert!(existing.is_none());
                assert!(!target.to_string().contains(POLICY_PASSWORD));
                let user = target.get("user").and_then(Value::as_object);
                assert!(user.is_some_and(|user| !user.contains_key("password")));
                Err(PolicyError::Forbidden(PolicyEvaluationResult::forbidden()))
            });
        policy_enforcer_mock
            .expect_health_check()
            .returning(|| Ok(()));

        let state = get_state_with_policy(identity_mock, policy_enforcer_mock).await?;

        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state.clone());

        let user = json!({
            "user": {
                "domain_id": "domain",
                "enabled": true,
                "name": "name",
                "password": POLICY_PASSWORD
            }
        });

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .uri("/")
                    .extension(vsc)
                    .body(Body::from(user.to_string()))?,
            )
            .await?;

        assert_eq!(response.status(), StatusCode::FORBIDDEN);

        Ok(())
    }

    #[tokio::test]
    async fn test_create_policy_denied() {
        let vsc = test_fixture_scoped();

        let state = get_mocked_state(Provider::mocked_builder(), false, None).await;

        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state.clone());

        let user = UserCreateRequest {
            user: ApiUserCreate::default()
                .domain_id("domain")
                .name("name")
                .build()
                .unwrap(),
        };

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .uri("/")
                    .extension(vsc)
                    .body(Body::from(serde_json::to_string(&user).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_create_unauth() {
        let state = get_mocked_state(Provider::mocked_builder(), false, None).await;

        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state.clone());

        let user = UserCreateRequest {
            user: ApiUserCreate::default()
                .domain_id("domain")
                .name("name")
                .build()
                .unwrap(),
        };

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .method("POST")
                    .header(http::header::CONTENT_TYPE, "application/json")
                    .uri("/")
                    .body(Body::from(serde_json::to_string(&user).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    /// The scope-less caller holds `manager` on domain "d1", where the user
    /// sits.
    async fn create_scopeless(target: Option<&str>) -> (StatusCode, Vec<Value>) {
        create_scopeless_user(target, json!({"domain_id": "d1", "name": "name"})).await
    }

    async fn create_scopeless_user(target: Option<&str>, user: Value) -> (StatusCode, Vec<Value>) {
        let mut identity_mock = MockIdentityProvider::default();
        identity_mock.expect_create_user().returning(|_, req| {
            // The driver cannot persist a user sitting nowhere.
            assert_eq!(req.domain_id.as_deref(), Some("d1"));
            Ok(UserResponseBuilder::default()
                .id("uid2")
                .domain_id("d1")
                .enabled(true)
                .name("name")
                .build()
                .unwrap())
        });
        let (state, seen) = scopeless_state(
            Provider::mocked_builder().mock_identity(identity_mock),
            MockAssignmentProvider::default(),
            MockResourceProvider::default(),
            1,
            true,
        )
        .await;
        let router = axum::Router::from(openapi_router().with_state(state));
        let status = send(router, "POST", "/", target, Some(json!({"user": user}))).await;
        let seen = seen.lock().unwrap().clone();
        (status, seen)
    }

    // The request says where the user sits, a header may only agree.
    #[tokio::test]
    async fn test_create_resolves_roles_where_the_user_sits() {
        for target in [None, Some("domain=\"d1\"")] {
            let (status, seen) = create_scopeless(target).await;
            assert_eq!(status, StatusCode::CREATED, "{target:?}");
            assert_eq!(seen[0]["domains"], json!({"d1": ["manager"]}), "{target:?}");
        }
        assert_eq!(
            create_scopeless(Some("system-scope=\"all\"")).await.1[0]["domains"],
            json!({})
        );
    }

    #[tokio::test]
    async fn test_create_target_disagreeing_with_the_user() {
        for target in ["domain=\"d2\"", "project=\"p1\""] {
            assert_eq!(
                create_scopeless(Some(target)).await.0,
                StatusCode::BAD_REQUEST,
                "{target}"
            );
        }
    }

    // Without `domain_id` the targeted domain is where the user sits.
    #[tokio::test]
    async fn test_create_takes_the_domain_of_the_target() {
        let (status, seen) =
            create_scopeless_user(Some("domain=\"d1\""), json!({"name": "name"})).await;
        assert_eq!(status, StatusCode::CREATED);
        assert_eq!(seen[0]["domains"], json!({"d1": ["manager"]}));
    }

    #[tokio::test]
    async fn test_create_without_any_domain() {
        for target in [None, Some("system-scope=\"all\"")] {
            assert_eq!(
                create_scopeless_user(target, json!({"name": "name"}))
                    .await
                    .0,
                StatusCode::BAD_REQUEST,
                "{target:?}"
            );
        }
    }
}
