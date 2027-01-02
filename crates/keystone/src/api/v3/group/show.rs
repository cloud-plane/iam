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

use super::types::{Group, GroupResponse};
use crate::api::auth::TargetedAuth;
use crate::api::common::with_self_link;
use crate::api::error::KeystoneApiError;
use crate::api::target::enforce_existing;
use crate::keystone::ServiceState;
use openstack_keystone_core::auth::ExecutionContext;

/// Get a single user group by ID.
#[utoipa::path(
    get,
    path = "/{group_id}",
    params(),
    responses(
        (status = OK, description = "Group object", body = GroupResponse),
        (status = 404, description = "Group not found", example = json!(KeystoneApiError::NotFound(String::from("id = 1"))))
    ),
    tag="groups"
)]
#[tracing::instrument(name = "api::group_get", level = "debug", skip(state))]
pub async fn show(
    TargetedAuth {
        subject: user_auth,
        target,
    }: TargetedAuth,
    OriginalUri(original_url): OriginalUri,
    Path(group_id): Path<String>,
    State(state): State<ServiceState>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    let current = state
        .provider
        .get_identity_provider()
        .get_group(&ExecutionContext::from_auth(&state, &user_auth), &group_id)
        .await?;
    enforce_existing(
        &state,
        &user_auth,
        target.as_ref(),
        current
            .as_ref()
            .map(|group| Place::Domain(group.domain_id.clone())),
        "identity/group/show",
        serde_json::json!({"group": current}),
    )
    .await?;

    match current {
        Some(current) => Ok((
            StatusCode::OK,
            Json(GroupResponse {
                group: with_self_link(Group::from(current), &original_url),
            }),
        )
            .into_response()),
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
    use http_body_util::BodyExt; // for `collect`
    use serde_json::{Value, json};
    use tower::ServiceExt; // for `call`, `oneshot`, and `ready`
    use tower_http::trace::TraceLayer;

    use super::super::openapi_router;
    use crate::api::tests::{get_mocked_state, test_fixture_scoped};
    use crate::identity::MockIdentityProvider;
    use crate::{
        api::v3::group::types::{GroupBuilder as ApiGroupBuilder, GroupResponse},
        provider::Provider,
    };
    use openstack_keystone_core_types::identity::*;

    #[tokio::test]
    async fn test_get() {
        let mut identity_mock = MockIdentityProvider::default();
        identity_mock
            .expect_get_group()
            .withf(|_, id: &'_ str| id == "foo")
            .returning(|_, _| Ok(None));

        identity_mock
            .expect_get_group()
            .withf(|_, id: &'_ str| id == "bar")
            .returning(|_, _| {
                Ok(Some(Group {
                    id: "bar".into(),
                    name: "name".into(),
                    domain_id: "did".into(),
                    ..Default::default()
                }))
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

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .uri("/foo")
                    .extension(vsc.clone())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NOT_FOUND);

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .uri("/bar")
                    .extension(vsc)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let res: GroupResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            ApiGroupBuilder::default()
                .id("bar")
                .links(openstack_keystone_api_types::ResourceLinks::new(
                    "/v3/groups/bar".into()
                ))
                .name("name")
                .domain_id("did")
                .build()
                .unwrap(),
            res.group,
        );
    }

    #[tokio::test]
    async fn test_get_unauth() {
        let state = crate::api::tests::get_mocked_state(
            crate::provider::Provider::mocked_builder(),
            false,
            None,
        )
        .await;

        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);

        let response = api
            .as_service()
            .oneshot(Request::builder().uri("/foo").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_get_not_allowed() {
        let mut identity_mock = MockIdentityProvider::default();

        identity_mock
            .expect_get_group()
            .withf(|_, id: &'_ str| id == "foo")
            .returning(|_, _| {
                Ok(Some(Group {
                    id: "foo".into(),
                    name: "name".into(),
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

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .uri("/foo")
                    .extension(vsc)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_get_not_found_not_allowed() {
        let mut identity_mock = MockIdentityProvider::default();
        identity_mock
            .expect_get_group()
            .withf(|_, id: &'_ str| id == "foo")
            .returning(|_, _| Ok(None));

        let vsc = test_fixture_scoped();
        let state = get_mocked_state(
            Provider::mocked_builder().mock_identity(identity_mock),
            false,
            None,
        )
        .await;

        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state.clone());

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .uri("/foo")
                    .extension(vsc)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    /// The scope-less caller holds `manager` on domain "d1", where the group
    /// sits.
    async fn show_scopeless(target: Option<&str>) -> (StatusCode, Vec<Value>) {
        let mut identity_mock = MockIdentityProvider::default();
        identity_mock.expect_get_group().returning(|_, _| {
            Ok(Some(Group {
                id: "g1".into(),
                name: "group".into(),
                domain_id: "d1".into(),
                ..Default::default()
            }))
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
        let status = send(router, "GET", "/g1", target, None).await;
        let seen = seen.lock().unwrap().clone();
        (status, seen)
    }

    // The stored group says where the group sits, a header may only agree.
    #[tokio::test]
    async fn test_show_resolves_roles_where_the_group_sits() {
        for target in [None, Some("domain=\"d1\"")] {
            let (status, seen) = show_scopeless(target).await;
            assert_eq!(status, StatusCode::OK, "{target:?}");
            assert_eq!(seen[0]["domains"], json!({"d1": ["manager"]}), "{target:?}");
        }
        assert_eq!(
            show_scopeless(Some("system-scope=\"all\"")).await.1[0]["domains"],
            json!({})
        );
    }

    #[tokio::test]
    async fn test_show_target_disagreeing_with_the_group() {
        for target in ["domain=\"d2\"", "project=\"p1\""] {
            assert_eq!(
                show_scopeless(Some(target)).await.0,
                StatusCode::BAD_REQUEST,
                "{target}"
            );
        }
    }
}
