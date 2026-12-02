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

//! # Show endpoint group API
use axum::{
    Json,
    extract::{OriginalUri, Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use openstack_keystone_core::policy::policy_object;

use super::types::{EndpointGroup, EndpointGroupResponse};
use crate::api::auth::Auth;
use crate::api::common::with_self_link;
use crate::api::error::KeystoneApiError;
use crate::keystone::ServiceState;
use openstack_keystone_core::auth::ExecutionContext;

/// Get single endpoint group (`HEAD` checks its existence).
#[utoipa::path(
    get,
    path = "/{endpoint_group_id}",
    description = "Get endpoint group by ID",
    params(),
    responses(
        (status = OK, description = "Endpoint group object", body = EndpointGroupResponse),
        (status = 404, description = "Endpoint group not found", example = json!(KeystoneApiError::NotFound{resource: "endpoint_group".into(), identifier: "id = 1".into()}))
    ),
    tag="OS-EP-FILTER"
)]
#[tracing::instrument(name = "api::endpoint_group_get", level = "debug", skip(state))]
pub(super) async fn show(
    Auth(user_auth): Auth,
    Path(endpoint_group_id): Path<String>,
    OriginalUri(original_url): OriginalUri,
    State(state): State<ServiceState>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    let current = state
        .provider
        .get_catalog_provider()
        .get_endpoint_group(
            &ExecutionContext::from_auth(&state, &user_auth),
            &endpoint_group_id,
        )
        .await?;

    state
        .policy_enforcer
        .enforce_serialized(
            "identity/endpoint_group/show",
            &user_auth,
            &serde_json::Value::Null,
            Some(&policy_object!({"endpoint_group": current})),
        )
        .await?;

    match current {
        Some(current) => Ok((
            StatusCode::OK,
            Json(EndpointGroupResponse {
                endpoint_group: with_self_link(EndpointGroup::from(current), &original_url),
            }),
        )
            .into_response()),
        _ => Err(KeystoneApiError::NotFound {
            resource: "endpoint_group".into(),
            identifier: endpoint_group_id,
        }),
    }
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    use super::super::test_util::{catalog_mock, send};
    use super::super::types::EndpointGroupResponse;
    use crate::api::tests::get_capturing_state;
    use crate::catalog::MockCatalogProvider;

    #[tokio::test]
    async fn test_show() {
        let (status, bytes) = send(catalog_mock(), true, true, "GET", "/foo", None).await;
        assert_eq!(StatusCode::OK, status);
        let res: EndpointGroupResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!("foo", res.endpoint_group.id);
        assert_eq!("sid", res.endpoint_group.filters["service_id"]);
    }

    #[tokio::test]
    async fn test_show_head() {
        let (status, _) = send(catalog_mock(), true, true, "HEAD", "/foo", None).await;
        assert_eq!(StatusCode::OK, status);
    }

    #[tokio::test]
    async fn test_show_not_found() {
        let mut mock = MockCatalogProvider::default();
        mock.expect_get_endpoint_group().returning(|_, _| Ok(None));
        let (status, _) = send(mock, true, true, "GET", "/foo", None).await;
        assert_eq!(StatusCode::NOT_FOUND, status);
    }

    #[tokio::test]
    async fn test_show_forbidden() {
        let (status, _) = send(catalog_mock(), false, true, "GET", "/foo", None).await;
        assert_eq!(StatusCode::FORBIDDEN, status);
    }

    #[tokio::test]
    async fn test_show_unauthorized() {
        let (status, _) = send(catalog_mock(), true, false, "GET", "/foo", None).await;
        assert_eq!(StatusCode::UNAUTHORIZED, status);
    }

    #[tokio::test]
    async fn test_show_policy_input_contract() {
        let (state, policy) = get_capturing_state(
            crate::provider::Provider::mocked_builder().mock_catalog(catalog_mock()),
        )
        .await;
        let mut api = super::super::openapi_router().with_state(state);
        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .uri("/foo")
                    .extension(crate::api::tests::test_fixture_scoped())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(StatusCode::OK, response.status());

        let calls = policy.calls();
        assert_eq!(1, calls.len());
        assert_eq!("identity/endpoint_group/show", calls[0].policy_name);
        crate::api::tests::policy_contract::assert_existing_presence(&calls[0].existing, true);
        crate::api::tests::policy_contract::assert_object_keys(
            calls[0].existing.as_ref().unwrap(),
            &["endpoint_group"],
        );
        crate::api::tests::policy_contract::assert_no_secrets(calls[0].existing.as_ref().unwrap());
    }
}
