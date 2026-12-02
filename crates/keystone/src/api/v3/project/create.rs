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
//! # Create project API
use axum::{
    extract::{Json, State},
    http::StatusCode,
    response::IntoResponse,
};
use openstack_keystone_core::policy::policy_object;
use validator::Validate;

use super::types::{ProjectCreateRequest, ProjectResponse};
use crate::api::error::KeystoneApiError;
use crate::keystone::ServiceState;
use crate::{api::auth::Auth, common::TracedJson};
use openstack_keystone_core::auth::ExecutionContext;

/// Create project.
///
/// Creates a project, where the project may act as a domain.
#[utoipa::path(
    post,
    path = "/",
    request_body = ProjectCreateRequest,
    responses(
        (status = CREATED, description = "Project created", body = ProjectResponse),
        (status = 400, description = "Invalid input"),
        (status = 500, description = "Internal error")
    ),
    tag="projects"
)]
#[tracing::instrument(name = "api::v3::project_create", level = "debug", skip(state))]
pub(super) async fn create(
    Auth(user_auth): Auth,
    State(state): State<ServiceState>,
    TracedJson(payload): TracedJson<ProjectCreateRequest>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    // Validate the request
    payload.validate()?;
    // A project acting as a domain has no owning domain. Without this check
    // the domain given here would satisfy the domain-scoped `manager` rule of
    // the project policy while a domain is created.
    if payload.project.is_domain && payload.project.domain_id.is_some() {
        return Err(KeystoneApiError::BadRequest(
            "domain_id must not be specified when is_domain is true".into(),
        ));
    }

    state
        .policy_enforcer
        .enforce_serialized(
            "identity/resource/project/create",
            &user_auth,
            &policy_object!({"project": payload.project}),
            None,
        )
        .await?;

    // A project acting as a domain is a domain: the domain policy applies too.
    if payload.project.is_domain {
        state
            .policy_enforcer
            .enforce_serialized(
                "identity/resource/domain/create",
                &user_auth,
                &policy_object!({"domain": {
                    "name": payload.project.name,
                    "description": payload.project.description,
                    "enabled": payload.project.enabled,
                }}),
                None,
            )
            .await?;
    }
    // A project acting as a domain is a domain.
    let ctx = ExecutionContext::from_auth(&state, &user_auth);
    let resource = state.provider.get_resource_provider();
    let created_project = if payload.project.is_domain {
        let domain = resource
            .create_domain(&ctx, super::domain::create_params(payload.project.into()))
            .await?;
        super::domain::as_project(domain)
    } else {
        resource
            .create_project(&ctx, payload.project.into())
            .await?
    };

    // Return response with 201 CREATED status
    Ok((
        StatusCode::CREATED,
        Json(ProjectResponse {
            project: created_project.into(),
        }),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode, header},
    };
    use http_body_util::BodyExt; // for `collect`
    use tower::ServiceExt; // for `call`, `oneshot`, and `ready`
    use tower_http::trace::TraceLayer;
    use tracing_test::traced_test;

    use openstack_keystone_core_types::resource::Project as ProviderProject;

    use super::super::openapi_router;
    use crate::api::tests::{get_mocked_state, test_fixture_scoped};
    use crate::api::v3::project::types::*;
    use crate::provider::Provider;
    use crate::resource::MockResourceProvider;

    #[traced_test]
    #[tokio::test]
    async fn test_allowed() {
        let mut resource_mock = MockResourceProvider::default();
        resource_mock.expect_create_project().returning(|_, _| {
            Ok(ProviderProject {
                tags: Default::default(),
                description: Some("A new project".into()),
                domain_id: "did".into(),
                enabled: true,
                extra: std::collections::HashMap::new(),
                id: "pid".into(),
                is_domain: false,
                name: "project_name".into(),
                parent_id: Some("ppid".into()),
                options: Default::default(),
            })
        });

        let provider_builder = Provider::mocked_builder().mock_resource(resource_mock);
        let vsc = test_fixture_scoped();
        let state = get_mocked_state(provider_builder, true, None).await;

        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state.clone());

        let req = ProjectCreateRequest {
            project: ProjectCreateBuilder::default()
                .name("name")
                .domain_id("did")
                .build()
                .unwrap(),
        };

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .extension(vsc)
                    .header(header::CONTENT_TYPE, "application/json")
                    .method("POST")
                    .body(Body::from(serde_json::to_string(&req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::CREATED);

        let body = response.into_body().collect().await.unwrap().to_bytes();

        let res: ProjectResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            Project {
                tags: Default::default(),
                description: Some("A new project".into()),
                domain_id: "did".into(),
                enabled: true,
                extra: std::collections::HashMap::new(),
                id: "pid".into(),
                links: Some(openstack_keystone_api_types::ResourceLinks::new(
                    "/v3/projects/pid".into()
                )),
                is_domain: false,
                name: "project_name".into(),
                parent_id: Some("ppid".into()),
                options: Default::default(),
            },
            res.project,
        );
    }

    #[traced_test]
    #[tokio::test]
    async fn test_not_allowed() {
        let vsc = test_fixture_scoped();
        let state = get_mocked_state(Provider::mocked_builder(), false, None).await;

        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state.clone());

        let req = ProjectCreateRequest {
            project: ProjectCreateBuilder::default()
                .name("name")
                .domain_id("did")
                .build()
                .unwrap(),
        };

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .extension(vsc)
                    .header(header::CONTENT_TYPE, "application/json")
                    .method("POST")
                    .body(Body::from(serde_json::to_string(&req).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    /// Request body of a project acting as a domain, with an optional
    /// `domain_id`.
    fn is_domain_request(domain_id: Option<&str>) -> Body {
        let mut project = serde_json::json!({"name": "name", "is_domain": true});
        if let Some(domain_id) = domain_id {
            project["domain_id"] = domain_id.into();
        }
        Body::from(serde_json::json!({ "project": project }).to_string())
    }

    #[traced_test]
    #[tokio::test]
    async fn test_is_domain_creates_a_domain() {
        let mut resource_mock = MockResourceProvider::default();
        resource_mock.expect_create_project().never();
        resource_mock.expect_create_domain().returning(|_, _| {
            Ok(openstack_keystone_core_types::resource::Domain {
                id: "did".into(),
                name: "name".into(),
                enabled: true,
                ..Default::default()
            })
        });

        let state = get_mocked_state(
            Provider::mocked_builder().mock_resource(resource_mock),
            true,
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
                    .uri("/")
                    .extension(test_fixture_scoped())
                    .header(header::CONTENT_TYPE, "application/json")
                    .method("POST")
                    .body(is_domain_request(None))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::CREATED);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let res: ProjectResponse = serde_json::from_slice(&body).unwrap();
        assert!(res.project.is_domain);
        assert_eq!(res.project.id, "did");
        assert_eq!(res.project.domain_id, "did");
        assert_eq!(res.project.parent_id, None);
    }

    /// A `domain_id` on a project acting as a domain must not reach the
    /// domain-scoped `manager` rule of the project policy.
    #[traced_test]
    #[tokio::test]
    async fn test_is_domain_with_domain_id_rejected() {
        let mut resource_mock = MockResourceProvider::default();
        resource_mock.expect_create_domain().never();
        resource_mock.expect_create_project().never();

        let state = get_mocked_state(
            Provider::mocked_builder().mock_resource(resource_mock),
            true,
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
                    .uri("/")
                    .extension(test_fixture_scoped())
                    .header(header::CONTENT_TYPE, "application/json")
                    .method("POST")
                    .body(is_domain_request(Some("did")))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
    }

    #[traced_test]
    #[tokio::test]
    async fn test_is_domain_not_allowed() {
        let mut resource_mock = MockResourceProvider::default();
        resource_mock.expect_create_domain().never();

        let state = get_mocked_state(
            Provider::mocked_builder().mock_resource(resource_mock),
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
                    .uri("/")
                    .extension(test_fixture_scoped())
                    .header(header::CONTENT_TYPE, "application/json")
                    .method("POST")
                    .body(is_domain_request(None))
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
}
