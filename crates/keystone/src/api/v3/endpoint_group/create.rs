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

//! # Create endpoint group API
use axum::{
    extract::{Json, OriginalUri, State},
    http::StatusCode,
    response::IntoResponse,
};
use openstack_keystone_core::policy::policy_object;
use validator::Validate;

use super::types::{EndpointGroupCreateRequest, EndpointGroupResponse};
use crate::api::auth::Auth;
use crate::api::common::with_self_link;
use crate::api::error::KeystoneApiError;
use crate::keystone::ServiceState;
use openstack_keystone_core::auth::ExecutionContext;

/// Create a new endpoint group.
#[utoipa::path(
    post,
    path = "/",
    responses(
        (status = CREATED, description = "Endpoint group created", body = EndpointGroupResponse),
        (status = 400, description = "Invalid input"),
        (status = 500, description = "Internal error")
    ),
    tag="OS-EP-FILTER"
)]
#[tracing::instrument(name = "api::v3::endpoint_group_create", level = "debug", skip(state))]
pub(super) async fn create(
    Auth(user_auth): Auth,
    OriginalUri(original_url): OriginalUri,
    State(state): State<ServiceState>,
    Json(payload): Json<EndpointGroupCreateRequest>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    payload.validate()?;

    state
        .policy_enforcer
        .enforce_serialized(
            "identity/endpoint_group/create",
            &user_auth,
            &policy_object!({"endpoint_group": payload.endpoint_group}),
            None,
        )
        .await?;

    let created = state
        .provider
        .get_catalog_provider()
        .create_endpoint_group(
            &ExecutionContext::from_auth(&state, &user_auth),
            payload.into(),
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(EndpointGroupResponse {
            endpoint_group: with_self_link(created.into(), &original_url),
        }),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use serde_json::json;

    use openstack_keystone_core_types::catalog::EndpointGroupCreate;

    use super::super::test_util::{group, send};
    use super::super::types::EndpointGroupResponse;
    use crate::api::tests::get_capturing_state;
    use crate::catalog::MockCatalogProvider;

    fn body() -> serde_json::Value {
        json!({"endpoint_group": {"name": "name", "filters": {"service_id": "sid"}}})
    }

    fn catalog() -> MockCatalogProvider {
        let mut mock = MockCatalogProvider::default();
        mock.expect_create_endpoint_group()
            .withf(|_, c: &EndpointGroupCreate| c.id.is_none() && c.name == "name")
            .returning(|_, _| Ok(group("new")));
        mock
    }

    #[tokio::test]
    async fn test_create() {
        let (status, bytes) = send(catalog(), true, true, "POST", "/", Some(body())).await;
        assert_eq!(StatusCode::CREATED, status);
        let res: EndpointGroupResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!("new", res.endpoint_group.id);
        assert_eq!(
            "/v3/OS-EP-FILTER/endpoint_groups/new",
            res.endpoint_group.links.unwrap().self_link
        );
    }

    #[tokio::test]
    async fn test_create_forbidden() {
        let (status, _) = send(catalog(), false, true, "POST", "/", Some(body())).await;
        assert_eq!(StatusCode::FORBIDDEN, status);
    }

    #[tokio::test]
    async fn test_create_unauthorized() {
        let (status, _) = send(catalog(), true, false, "POST", "/", Some(body())).await;
        assert_eq!(StatusCode::UNAUTHORIZED, status);
    }

    #[tokio::test]
    async fn test_create_invalid_empty_name() {
        let body = json!({"endpoint_group": {"name": "", "filters": {}}});
        let (status, _) = send(catalog(), true, true, "POST", "/", Some(body)).await;
        assert_eq!(StatusCode::BAD_REQUEST, status);
    }

    #[tokio::test]
    async fn test_create_policy_input_contract() {
        use axum::{body::Body, http::Request};
        use tower::ServiceExt;

        let (state, policy) = get_capturing_state(
            crate::provider::Provider::mocked_builder().mock_catalog(catalog()),
        )
        .await;
        let mut api = super::super::openapi_router().with_state(state);
        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .method("POST")
                    .extension(crate::api::tests::test_fixture_scoped())
                    .header("Content-Type", "application/json")
                    .body(Body::from(serde_json::to_string(&body()).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(StatusCode::CREATED, response.status());

        let calls = policy.calls();
        assert_eq!(1, calls.len());
        assert_eq!("identity/endpoint_group/create", calls[0].policy_name);
        crate::api::tests::policy_contract::assert_object_keys(
            &calls[0].target,
            &["endpoint_group"],
        );
        crate::api::tests::policy_contract::assert_existing_presence(&calls[0].existing, false);
        crate::api::tests::policy_contract::assert_no_secrets(&calls[0].target);
    }
}
