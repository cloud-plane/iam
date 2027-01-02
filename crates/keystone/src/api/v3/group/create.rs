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
    Json, debug_handler,
    extract::{OriginalUri, State},
    http::StatusCode,
    response::IntoResponse,
};
use openstack_keystone_core::policy_grants::Place;
use validator::Validate;

use super::types::{Group, GroupCreateRequest, GroupResponse};
use crate::api::auth::TargetedAuth;
use crate::api::common::with_self_link;
use crate::api::error::KeystoneApiError;
use crate::api::target::enforce_placed;
use crate::keystone::ServiceState;
use openstack_keystone_core::auth::ExecutionContext;

/// Create new user group.
#[utoipa::path(
    post,
    path = "/",
    responses(
        (status = CREATED, description = "Group object", body = GroupResponse),
    ),
    tag="groups"
)]
#[tracing::instrument(name = "api::create_group", level = "debug", skip(state))]
#[debug_handler]
pub async fn create(
    TargetedAuth {
        subject: user_auth,
        target,
    }: TargetedAuth,
    OriginalUri(original_url): OriginalUri,
    State(state): State<ServiceState>,
    Json(req): Json<GroupCreateRequest>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    req.validate()?;
    // The new group says where it sits, the header may only agree.
    enforce_placed(
        &state,
        &user_auth,
        target.as_ref(),
        &[Place::Domain(req.group.domain_id.clone())],
        "identity/group/create",
        serde_json::json!({"group": req.group}),
        None,
    )
    .await?;

    let res = state
        .provider
        .get_identity_provider()
        .create_group(&ExecutionContext::from_auth(&state, &user_auth), req.into())
        .await?;
    Ok((
        StatusCode::CREATED,
        Json(GroupResponse {
            group: with_self_link(Group::from(res), &original_url),
        }),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use crate::api::target::testing::{scopeless_state, send};
    use crate::assignment::MockAssignmentProvider;
    use crate::resource::MockResourceProvider;
    use axum::{
        body::Body,
        http::{Request, StatusCode, header},
    };
    use http_body_util::BodyExt; // for `collect`
    use serde_json::{Value, json};
    use tower::ServiceExt; // for `call`, `oneshot`, and `ready`
    use tower_http::trace::TraceLayer;

    use super::super::openapi_router;
    use crate::api::tests::{get_mocked_state, test_fixture_scoped};
    use crate::identity::MockIdentityProvider;
    use crate::{
        api::v3::group::types::{
            GroupCreateBuilder as ApiGroupCreateBuilder, GroupCreateRequest, GroupResponse,
        },
        provider::Provider,
    };
    use openstack_keystone_core_types::identity::*;

    #[tokio::test]
    async fn test_create() {
        let mut identity_mock = MockIdentityProvider::default();
        identity_mock
            .expect_create_group()
            .withf(|_, req: &GroupCreate| req.domain_id == "domain" && req.name == "name")
            .returning(|_, req| {
                Ok(Group {
                    id: "bar".into(),
                    domain_id: req.domain_id,
                    name: req.name,
                    ..Default::default()
                })
            });

        let vsc = test_fixture_scoped();
        let state = get_mocked_state(
            Provider::mocked_builder().mock_identity(identity_mock),
            true,
            None,
        )
        .await;

        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state.clone());

        let req = GroupCreateRequest {
            group: ApiGroupCreateBuilder::default()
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
                    .header(header::CONTENT_TYPE, "application/json")
                    .uri("/")
                    .extension(vsc)
                    .body(Body::from(serde_json::to_string(&req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::CREATED);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let res: GroupResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(res.group.name, req.group.name);
        assert_eq!(res.group.domain_id, req.group.domain_id);
    }

    #[tokio::test]
    async fn test_create_unauth() {
        let state = crate::api::tests::get_mocked_state(
            crate::provider::Provider::mocked_builder(),
            false,
            None,
        )
        .await;

        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);

        let req = crate::api::v3::group::types::GroupCreateRequest {
            group: crate::api::v3::group::types::GroupCreateBuilder::default()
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
                    .header(header::CONTENT_TYPE, "application/json")
                    .uri("/")
                    .body(Body::from(serde_json::to_string(&req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_create_not_allowed() {
        let vsc = test_fixture_scoped();
        let state = crate::api::tests::get_mocked_state(
            crate::provider::Provider::mocked_builder(),
            false,
            None,
        )
        .await;

        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);

        let req = crate::api::v3::group::types::GroupCreateRequest {
            group: crate::api::v3::group::types::GroupCreateBuilder::default()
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
                    .header(header::CONTENT_TYPE, "application/json")
                    .uri("/")
                    .extension(vsc)
                    .body(Body::from(serde_json::to_string(&req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    /// The scope-less caller holds `manager` on domain "d1", where the group
    /// sits.
    async fn create_scopeless(target: Option<&str>) -> (StatusCode, Vec<Value>) {
        let mut identity_mock = MockIdentityProvider::default();
        identity_mock.expect_create_group().returning(|_, _| {
            Ok(Group {
                id: "g1".into(),
                name: "group".into(),
                domain_id: "d1".into(),
                ..Default::default()
            })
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
        let status = send(
            router,
            "POST",
            "/",
            target,
            Some(json!({"group": {"domain_id": "d1", "name": "group"}})),
        )
        .await;
        let seen = seen.lock().unwrap().clone();
        (status, seen)
    }

    // The request says where the group sits, a header may only agree.
    #[tokio::test]
    async fn test_create_resolves_roles_where_the_group_sits() {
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
    async fn test_create_target_disagreeing_with_the_group() {
        for target in ["domain=\"d2\"", "project=\"p1\""] {
            assert_eq!(
                create_scopeless(Some(target)).await.0,
                StatusCode::BAD_REQUEST,
                "{target}"
            );
        }
    }
}
