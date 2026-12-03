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

//! # Endpoint group API
//!
//! `/v3/OS-EP-FILTER/endpoint_groups`.

use utoipa_axum::{router::OpenApiRouter, routes};

use crate::keystone::ServiceState;

mod create;
mod delete;
mod list;
mod show;
pub mod types;
mod update;

pub(super) fn openapi_router() -> OpenApiRouter<ServiceState> {
    OpenApiRouter::new()
        .routes(routes!(list::list, create::create))
        .routes(routes!(show::show, delete::delete, update::update))
}

/// Helpers shared by the handler tests.
#[cfg(test)]
mod test_util {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    use tower_http::trace::TraceLayer;

    use openstack_keystone_core_types::catalog::{EndpointGroup, EndpointGroupBuilder};

    use super::openapi_router;
    use crate::api::tests::{get_mocked_state, test_fixture_scoped};
    use crate::catalog::MockCatalogProvider;
    use crate::provider::Provider;

    pub(super) fn group(id: &str) -> EndpointGroup {
        EndpointGroupBuilder::default()
            .id(id)
            .name("name")
            .description("desc")
            .filters([("service_id".to_string(), serde_json::json!("sid"))])
            .build()
            .unwrap()
    }

    pub(super) fn catalog_mock() -> MockCatalogProvider {
        let mut mock = MockCatalogProvider::default();
        mock.expect_get_endpoint_group()
            .withf(|_, id: &'_ str| id == "foo")
            .returning(|_, id| Ok(Some(group(id))));
        mock
    }

    /// Send a request to the router and return status and body.
    pub(super) async fn send(
        catalog: MockCatalogProvider,
        allowed: bool,
        authenticated: bool,
        method: &str,
        uri: &str,
        body: Option<serde_json::Value>,
    ) -> (StatusCode, axum::body::Bytes) {
        let state = get_mocked_state(
            Provider::mocked_builder().mock_catalog(catalog),
            allowed,
            None,
        )
        .await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);
        let mut builder = Request::builder().uri(uri).method(method);
        if authenticated {
            builder = builder.extension(test_fixture_scoped());
        }
        let body = match body {
            Some(body) => {
                builder = builder.header("Content-Type", "application/json");
                Body::from(serde_json::to_string(&body).unwrap())
            }
            None => Body::empty(),
        };
        let response = api
            .as_service()
            .oneshot(builder.body(body).unwrap())
            .await
            .unwrap();
        let status = response.status();
        (
            status,
            response.into_body().collect().await.unwrap().to_bytes(),
        )
    }
}
