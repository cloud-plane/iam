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

//! # Update endpoint group API
use axum::{
    Json,
    extract::{OriginalUri, Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use openstack_keystone_core::policy::{PolicyObject, policy_object};
use validator::Validate;

use super::types::{EndpointGroup, EndpointGroupResponse, EndpointGroupUpdateRequest};
use crate::api::auth::Auth;
use crate::api::common::with_self_link;
use crate::api::error::KeystoneApiError;
use crate::keystone::ServiceState;
use openstack_keystone_core::auth::ExecutionContext;

/// Update existing endpoint group.
#[utoipa::path(
    patch,
    path = "/{endpoint_group_id}",
    description = "Update endpoint group by ID",
    params(),
    responses(
        (status = OK, description = "Updated endpoint group", body = EndpointGroupResponse),
        (status = 404, description = "Endpoint group not found", example = json!(KeystoneApiError::NotFound{resource: "endpoint_group".into(), identifier: "id = 1".into()}))
    ),
    tag="OS-EP-FILTER"
)]
#[tracing::instrument(name = "api::endpoint_group_update", level = "debug", skip(state))]
pub(super) async fn update(
    Auth(user_auth): Auth,
    Path(endpoint_group_id): Path<String>,
    OriginalUri(original_url): OriginalUri,
    State(state): State<ServiceState>,
    Json(req): Json<EndpointGroupUpdateRequest>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    req.validate()?;

    let exec = ExecutionContext::from_auth(&state, &user_auth);
    let current = state
        .provider
        .get_catalog_provider()
        .get_endpoint_group(&exec, &endpoint_group_id)
        .await?;

    let existing = current
        .as_ref()
        .map(|c| PolicyObject::single("endpoint_group", c));

    state
        .policy_enforcer
        .enforce_serialized(
            "identity/endpoint_group/update",
            &user_auth,
            &policy_object!({"endpoint_group": req.endpoint_group}),
            existing.as_ref().map(|v| v as _),
        )
        .await?;

    match current {
        Some(_) => {
            let updated = state
                .provider
                .get_catalog_provider()
                .update_endpoint_group(&exec, &endpoint_group_id, req.into())
                .await?;
            Ok((
                StatusCode::OK,
                Json(EndpointGroupResponse {
                    endpoint_group: with_self_link(EndpointGroup::from(updated), &original_url),
                }),
            )
                .into_response())
        }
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
    use serde_json::json;
    use tower::ServiceExt;

    use openstack_keystone_core_types::catalog::EndpointGroupUpdate;

    use super::super::test_util::{catalog_mock, group, send};
    use super::super::types::EndpointGroupResponse;
    use crate::api::tests::get_capturing_state;
    use crate::catalog::MockCatalogProvider;

    fn body() -> serde_json::Value {
        json!({"endpoint_group": {"description": "new"}})
    }

    fn catalog() -> MockCatalogProvider {
        let mut mock = catalog_mock();
        mock.expect_update_endpoint_group()
            .withf(|_, id: &'_ str, u: &EndpointGroupUpdate| {
                id == "foo" && u.description.as_deref() == Some("new") && u.name.is_none()
            })
            .returning(|_, id, _| Ok(group(id)));
        mock
    }

    #[tokio::test]
    async fn test_update() {
        let (status, bytes) = send(catalog(), true, true, "PATCH", "/foo", Some(body())).await;
        assert_eq!(StatusCode::OK, status);
        let res: EndpointGroupResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!("foo", res.endpoint_group.id);
    }

    #[tokio::test]
    async fn test_update_not_found() {
        let mut mock = MockCatalogProvider::default();
        mock.expect_get_endpoint_group().returning(|_, _| Ok(None));
        let (status, _) = send(mock, true, true, "PATCH", "/foo", Some(body())).await;
        assert_eq!(StatusCode::NOT_FOUND, status);
    }

    #[tokio::test]
    async fn test_update_forbidden() {
        let (status, _) = send(catalog(), false, true, "PATCH", "/foo", Some(body())).await;
        assert_eq!(StatusCode::FORBIDDEN, status);
    }

    #[tokio::test]
    async fn test_update_unauthorized() {
        let (status, _) = send(catalog(), true, false, "PATCH", "/foo", Some(body())).await;
        assert_eq!(StatusCode::UNAUTHORIZED, status);
    }

    #[tokio::test]
    async fn test_update_policy_input_contract() {
        let (state, policy) = get_capturing_state(
            crate::provider::Provider::mocked_builder().mock_catalog(catalog()),
        )
        .await;
        let mut api = super::super::openapi_router().with_state(state);
        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .uri("/foo")
                    .method("PATCH")
                    .extension(crate::api::tests::test_fixture_scoped())
                    .header("Content-Type", "application/json")
                    .body(Body::from(serde_json::to_string(&body()).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(StatusCode::OK, response.status());

        let calls = policy.calls();
        assert_eq!(1, calls.len());
        assert_eq!("identity/endpoint_group/update", calls[0].policy_name);
        crate::api::tests::policy_contract::assert_object_keys(
            &calls[0].target,
            &["endpoint_group"],
        );
        crate::api::tests::policy_contract::assert_existing_presence(&calls[0].existing, true);
        crate::api::tests::policy_contract::assert_no_secrets(&calls[0].target);
    }
}
