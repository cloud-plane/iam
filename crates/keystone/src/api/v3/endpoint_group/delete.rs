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

//! # Delete endpoint group API
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use openstack_keystone_core::policy::policy_object;

use crate::api::auth::Auth;
use crate::api::error::KeystoneApiError;
use crate::keystone::ServiceState;
use openstack_keystone_core::auth::ExecutionContext;

/// Delete an endpoint group.
#[utoipa::path(
    delete,
    path = "/{endpoint_group_id}",
    description = "Delete endpoint group by ID",
    params(),
    responses(
        (status = NO_CONTENT, description = "Endpoint group deleted"),
        (status = 404, description = "Endpoint group not found", example = json!(KeystoneApiError::NotFound{resource: "endpoint_group".into(), identifier: "id = 1".into()}))
    ),
    tag="OS-EP-FILTER"
)]
#[tracing::instrument(name = "api::endpoint_group_delete", level = "debug", skip(state))]
pub(super) async fn delete(
    Auth(user_auth): Auth,
    Path(endpoint_group_id): Path<String>,
    State(state): State<ServiceState>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    let exec = ExecutionContext::from_auth(&state, &user_auth);
    let current = state
        .provider
        .get_catalog_provider()
        .get_endpoint_group(&exec, &endpoint_group_id)
        .await?;

    state
        .policy_enforcer
        .enforce_serialized(
            "identity/endpoint_group/delete",
            &user_auth,
            &serde_json::Value::Null,
            Some(&policy_object!({"endpoint_group": current})),
        )
        .await?;

    match current {
        Some(_) => {
            state
                .provider
                .get_catalog_provider()
                .delete_endpoint_group(&exec, &endpoint_group_id)
                .await?;
            Ok(StatusCode::NO_CONTENT.into_response())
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
    use tower::ServiceExt;

    use super::super::test_util::{catalog_mock, send};
    use crate::api::tests::get_capturing_state;
    use crate::catalog::MockCatalogProvider;

    fn catalog() -> MockCatalogProvider {
        let mut mock = catalog_mock();
        mock.expect_delete_endpoint_group()
            .withf(|_, id: &'_ str| id == "foo")
            .returning(|_, _| Ok(()));
        mock
    }

    #[tokio::test]
    async fn test_delete() {
        let (status, _) = send(catalog(), true, true, "DELETE", "/foo", None).await;
        assert_eq!(StatusCode::NO_CONTENT, status);
    }

    #[tokio::test]
    async fn test_delete_not_found() {
        let mut mock = MockCatalogProvider::default();
        mock.expect_get_endpoint_group().returning(|_, _| Ok(None));
        let (status, _) = send(mock, true, true, "DELETE", "/foo", None).await;
        assert_eq!(StatusCode::NOT_FOUND, status);
    }

    #[tokio::test]
    async fn test_delete_forbidden() {
        let (status, _) = send(catalog(), false, true, "DELETE", "/foo", None).await;
        assert_eq!(StatusCode::FORBIDDEN, status);
    }

    #[tokio::test]
    async fn test_delete_unauthorized() {
        let (status, _) = send(catalog(), true, false, "DELETE", "/foo", None).await;
        assert_eq!(StatusCode::UNAUTHORIZED, status);
    }

    #[tokio::test]
    async fn test_delete_policy_input_contract() {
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
                    .method("DELETE")
                    .extension(crate::api::tests::test_fixture_scoped())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(StatusCode::NO_CONTENT, response.status());

        let calls = policy.calls();
        assert_eq!(1, calls.len());
        assert_eq!("identity/endpoint_group/delete", calls[0].policy_name);
        crate::api::tests::policy_contract::assert_existing_presence(&calls[0].existing, true);
        crate::api::tests::policy_contract::assert_object_keys(
            calls[0].existing.as_ref().unwrap(),
            &["endpoint_group"],
        );
        crate::api::tests::policy_contract::assert_no_secrets(calls[0].existing.as_ref().unwrap());
    }
}
