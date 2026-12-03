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

//! # List endpoint groups API
use axum::{
    Json,
    extract::{OriginalUri, Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use openstack_keystone_core::policy::policy_object;

use super::types::{EndpointGroup, EndpointGroupList, EndpointGroupListParameters};
use crate::api::auth::Auth;
use crate::api::common::with_self_link;
use crate::api::error::KeystoneApiError;
use crate::keystone::ServiceState;
use openstack_keystone_core::auth::ExecutionContext;

/// List endpoint groups.
#[utoipa::path(
    get,
    path = "/",
    params(EndpointGroupListParameters),
    description = "List endpoint groups",
    responses(
        (status = OK, description = "List of endpoint groups", body = EndpointGroupList),
        (status = 500, description = "Internal error", example = json!(KeystoneApiError::InternalError(String::from("id = 1"))))
    ),
    tag="OS-EP-FILTER"
)]
#[tracing::instrument(name = "api::endpoint_group_list", level = "debug", skip(state))]
pub(super) async fn list(
    Auth(user_auth): Auth,
    OriginalUri(original_url): OriginalUri,
    Query(query): Query<EndpointGroupListParameters>,
    State(state): State<ServiceState>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    state
        .policy_enforcer
        .enforce_serialized(
            "identity/endpoint_group/list",
            &user_auth,
            &policy_object!({"endpoint_group": query}),
            None,
        )
        .await?;

    let endpoint_groups: Vec<EndpointGroup> = state
        .provider
        .get_catalog_provider()
        .list_endpoint_groups(
            &ExecutionContext::from_auth(&state, &user_auth),
            &query.into(),
        )
        .await?
        .into_iter()
        .map(|x| {
            let mut item = EndpointGroup::from(x);
            item = with_self_link(item, &original_url);
            item
        })
        .collect();

    Ok((StatusCode::OK, Json(EndpointGroupList { endpoint_groups })).into_response())
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt;

    use openstack_keystone_core_types::catalog::EndpointGroupListParameters;

    use super::super::test_util::{group, send};
    use super::super::types::EndpointGroupList;
    use crate::api::tests::get_capturing_state;
    use crate::catalog::MockCatalogProvider;

    fn catalog() -> MockCatalogProvider {
        let mut mock = MockCatalogProvider::default();
        mock.expect_list_endpoint_groups()
            .withf(|_, p: &EndpointGroupListParameters| p.name.as_deref() == Some("name"))
            .returning(|_, _| Ok(vec![group("a"), group("b")]));
        mock
    }

    #[tokio::test]
    async fn test_list() {
        let (status, bytes) = send(catalog(), true, true, "GET", "/?name=name", None).await;
        assert_eq!(StatusCode::OK, status);
        let res: EndpointGroupList = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(2, res.endpoint_groups.len());
        assert_eq!(
            "/v3/OS-EP-FILTER/endpoint_groups/a",
            res.endpoint_groups[0].links.as_ref().unwrap().self_link
        );
    }

    #[tokio::test]
    async fn test_list_forbidden() {
        let (status, _) = send(catalog(), false, true, "GET", "/?name=name", None).await;
        assert_eq!(StatusCode::FORBIDDEN, status);
    }

    #[tokio::test]
    async fn test_list_unauthorized() {
        let (status, _) = send(catalog(), true, false, "GET", "/?name=name", None).await;
        assert_eq!(StatusCode::UNAUTHORIZED, status);
    }

    #[tokio::test]
    async fn test_list_policy_input_contract() {
        let (state, policy) = get_capturing_state(
            crate::provider::Provider::mocked_builder().mock_catalog(catalog()),
        )
        .await;
        let mut api = super::super::openapi_router().with_state(state);
        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .uri("/?name=name")
                    .extension(crate::api::tests::test_fixture_scoped())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(StatusCode::OK, response.status());

        let calls = policy.calls();
        assert_eq!(1, calls.len());
        assert_eq!("identity/endpoint_group/list", calls[0].policy_name);
        crate::api::tests::policy_contract::assert_object_keys(
            &calls[0].target,
            &["endpoint_group"],
        );
        crate::api::tests::policy_contract::assert_existing_presence(&calls[0].existing, false);
        crate::api::tests::policy_contract::assert_no_secrets(&calls[0].target);
    }
}
