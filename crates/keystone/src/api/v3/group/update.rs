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
    extract::{OriginalUri, Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use openstack_keystone_core::policy_grants::Place;
use validator::Validate;

use super::types::{Group, GroupResponse, GroupUpdateRequest};
use crate::api::auth::TargetedAuth;
use crate::api::common::with_self_link;
use crate::api::error::KeystoneApiError;
use crate::api::target::enforce_placed;
use crate::keystone::ServiceState;
use openstack_keystone_core::auth::ExecutionContext;

/// Update existing group
#[utoipa::path(
    patch,
    path = "/{group_id}",
    description = "Update group by ID",
    params(),
    responses(
        (status = OK, description = "Updated group", body = GroupResponse),
        (status = 404, description = "Group not found", example = json!(KeystoneApiError::NotFound{resource: "group".into(), identifier: "id = 1".into()}))
    ),
    tag="groups"
)]
#[tracing::instrument(name = "api::update_group", level = "debug", skip(state))]
pub(super) async fn update(
    TargetedAuth {
        subject: user_auth,
        target,
    }: TargetedAuth,
    OriginalUri(original_url): OriginalUri,
    Path(group_id): Path<String>,
    State(state): State<ServiceState>,
    Json(req): Json<GroupUpdateRequest>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    req.validate()?;

    // Fetch the current group to pass it as existing object into the policy
    // evaluation
    let current = state
        .provider
        .get_identity_provider()
        .get_group(&ExecutionContext::from_auth(&state, &user_auth), &group_id)
        .await?;

    // The stored group says where it sits, the header may only agree.
    let places: Vec<Place> = current
        .iter()
        .map(|group| Place::Domain(group.domain_id.clone()))
        .collect();
    enforce_placed(
        &state,
        &user_auth,
        target.as_ref(),
        &places,
        "identity/group/update",
        serde_json::json!({"group": req.group}),
        Some(serde_json::json!({"group": current})),
    )
    .await?;

    match current {
        Some(_) => {
            let group = state
                .provider
                .get_identity_provider()
                .update_group(
                    &ExecutionContext::from_auth(&state, &user_auth),
                    &group_id,
                    req.into(),
                )
                .await?;
            Ok((
                StatusCode::OK,
                Json(GroupResponse {
                    group: with_self_link(Group::from(group), &original_url),
                }),
            )
                .into_response())
        }
        _ => Err(KeystoneApiError::NotFound {
            resource: "group".into(),
            identifier: group_id,
        }),
    }
}

#[cfg(test)]
mod tests {
    use crate::api::target::testing::{scopeless_state, send};
    use crate::assignment::MockAssignmentProvider;
    use crate::resource::MockResourceProvider;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use serde_json::{Value, json};
    use tower::ServiceExt;
    use tower_http::trace::TraceLayer;

    use openstack_keystone_core_types::identity::*;

    use super::super::openapi_router;
    use crate::api::tests::{get_mocked_state, test_fixture_scoped};
    use crate::api::v3::group::types::{GroupResponse, GroupUpdateBuilder as ApiGroupUpdate};
    use crate::identity::MockIdentityProvider;
    use crate::provider::Provider;

    #[tokio::test]
    async fn test_update_success() {
        let mut identity_mock = MockIdentityProvider::default();
        identity_mock
            .expect_get_group()
            .withf(|_, id: &'_ str| id == "foo")
            .returning(|_, _| {
                Ok(Some(Group {
                    id: "foo".into(),
                    name: "old_name".into(),
                    domain_id: "did".into(),
                    ..Default::default()
                }))
            });
        identity_mock
            .expect_update_group()
            .withf(|_, id: &'_ str, _: &GroupUpdate| id == "foo")
            .returning(|_, _, _| {
                Ok(Group {
                    id: "foo".into(),
                    name: "new_name".into(),
                    domain_id: "did".into(),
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
            .with_state(state);

        let req = crate::api::v3::group::types::GroupUpdateRequest {
            group: ApiGroupUpdate::default().name("new_name").build().unwrap(),
        };

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/foo")
                    .extension(vsc)
                    .header("Content-Type", "application/json")
                    .body(Body::from(serde_json::to_string(&req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let res: GroupResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(res.group.name, "new_name");
        assert_eq!(res.group.id, "foo");
    }

    #[tokio::test]
    async fn test_update_not_found() {
        let mut identity_mock = MockIdentityProvider::default();
        identity_mock
            .expect_get_group()
            .withf(|_, id: &'_ str| id == "foo")
            .returning(|_, _| Ok(None));

        let vsc = test_fixture_scoped();
        let state = get_mocked_state(
            Provider::mocked_builder().mock_identity(identity_mock),
            true,
            None,
        )
        .await;

        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);

        let req = crate::api::v3::group::types::GroupUpdateRequest {
            group: ApiGroupUpdate::default().name("new_name").build().unwrap(),
        };

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/foo")
                    .extension(vsc)
                    .header("Content-Type", "application/json")
                    .body(Body::from(serde_json::to_string(&req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    #[tokio::test]
    async fn test_update_forbidden() {
        let mut identity_mock = MockIdentityProvider::default();
        identity_mock
            .expect_get_group()
            .withf(|_, id: &'_ str| id == "foo")
            .returning(|_, _| {
                Ok(Some(Group {
                    id: "foo".into(),
                    name: "old_name".into(),
                    domain_id: "did".into(),
                    ..Default::default()
                }))
            });

        let vsc = test_fixture_scoped();
        let state = get_mocked_state(
            Provider::mocked_builder().mock_identity(identity_mock),
            false,
            None,
        )
        .await;

        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);

        let req = crate::api::v3::group::types::GroupUpdateRequest {
            group: ApiGroupUpdate::default().name("new_name").build().unwrap(),
        };

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/foo")
                    .extension(vsc)
                    .header("Content-Type", "application/json")
                    .body(Body::from(serde_json::to_string(&req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_update_unauthorized() {
        let state = get_mocked_state(Provider::mocked_builder(), true, None).await;

        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);

        let req = crate::api::v3::group::types::GroupUpdateRequest {
            group: ApiGroupUpdate::default().name("new_name").build().unwrap(),
        };

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .method("PATCH")
                    .uri("/foo")
                    .header("Content-Type", "application/json")
                    .body(Body::from(serde_json::to_string(&req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_update_rejects_put() {
        let state = get_mocked_state(Provider::mocked_builder(), true, None).await;

        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .method("PUT")
                    .uri("/foo")
                    .header("Content-Type", "application/json")
                    .body(Body::from(r#"{"group":{"name":"updated"}}"#))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::METHOD_NOT_ALLOWED);
    }

    /// The scope-less caller holds `manager` on domain "d1", where the group
    /// sits.
    async fn update_scopeless(target: Option<&str>) -> (StatusCode, Vec<Value>) {
        let mut identity_mock = MockIdentityProvider::default();
        identity_mock.expect_get_group().returning(|_, _| {
            Ok(Some(Group {
                id: "g1".into(),
                name: "group".into(),
                domain_id: "d1".into(),
                ..Default::default()
            }))
        });
        identity_mock.expect_update_group().returning(|_, _, _| {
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
            "PATCH",
            "/g1",
            target,
            Some(json!({"group": {"name": "new"}})),
        )
        .await;
        let seen = seen.lock().unwrap().clone();
        (status, seen)
    }

    // The stored group says where the group sits, a header may only agree.
    #[tokio::test]
    async fn test_update_resolves_roles_where_the_group_sits() {
        for target in [None, Some("domain=\"d1\"")] {
            let (status, seen) = update_scopeless(target).await;
            assert_eq!(status, StatusCode::OK, "{target:?}");
            assert_eq!(seen[0]["domains"], json!({"d1": ["manager"]}), "{target:?}");
        }
        assert_eq!(
            update_scopeless(Some("system-scope=\"all\"")).await.1[0]["domains"],
            json!({})
        );
    }

    #[tokio::test]
    async fn test_update_target_disagreeing_with_the_group() {
        for target in ["domain=\"d2\"", "project=\"p1\""] {
            assert_eq!(
                update_scopeless(Some(target)).await.0,
                StatusCode::BAD_REQUEST,
                "{target}"
            );
        }
    }
}
