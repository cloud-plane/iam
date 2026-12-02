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
//! # List projects API

use axum::{
    Json,
    extract::{OriginalUri, Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use openstack_keystone_core::policy::policy_object;
use validator::Validate;

use openstack_keystone_api_types::PaginationQuery;
use openstack_keystone_core_types::ListPagination;
use openstack_keystone_core_types::resource::DomainListParameters;

use super::domain::as_project;
use super::types::{Project, ProjectList, ProjectListParameters};
use crate::api::auth::Auth;
use crate::api::common::paginate_forward;
use crate::api::error::KeystoneApiError;
use crate::keystone::ServiceState;
use openstack_keystone_core::auth::ExecutionContext;

/// List projects
#[utoipa::path(
    get,
    path = "/",
    params(ProjectListParameters, PaginationQuery),
    description = "List projects",
    responses(
        (status = OK, description = "List of projects", body = ProjectList),
        (status = 500, description = "Internal error", example = json!(KeystoneApiError::InternalError(String::from("id = 1"))))
    ),
    tag="projects"
)]
#[tracing::instrument(name = "api::v3::project_list", level = "debug", skip(state))]
pub(super) async fn list(
    Auth(user_auth): Auth,
    OriginalUri(original_url): OriginalUri,
    Query(query): Query<ProjectListParameters>,
    Query(pagination): Query<PaginationQuery>,
    State(state): State<ServiceState>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    query.validate()?;
    state
        .policy_enforcer
        .enforce_serialized(
            "identity/resource/project/list",
            &user_auth,
            &policy_object!({"project": query}),
            None,
        )
        .await?;

    let config = state.config_manager.config.read().await;
    let mut provider_params =
        openstack_keystone_core_types::resource::ProjectListParameters::from(query);
    provider_params.pagination = ListPagination {
        limit: config.resolve_list_limit(&config.resource.list_limit, pagination.limit),
        marker: pagination.marker.clone(),
        page_reverse: false,
    };

    let ctx = ExecutionContext::from_auth(&state, &user_auth);
    let resource = state.provider.get_resource_provider();
    // As in python-keystone, a listing of projects acting as domains is a
    // listing of domains.
    let projects: Vec<Project> = if provider_params.is_domain == Some(true) {
        // The project list policy admits a domain scoped reader, which must
        // not see other domains: listing domains has its own policy.
        state
            .policy_enforcer
            .enforce_serialized(
                "identity/resource/domain/list",
                &user_auth,
                &policy_object!({"domain": {
                    "ids": provider_params.ids,
                    "name": provider_params.name,
                }}),
                None,
            )
            .await?;
        let domain_params = DomainListParameters {
            ids: provider_params.ids,
            name: provider_params.name,
            enabled: provider_params.enabled,
            pagination: provider_params.pagination,
        };
        resource
            .list_domains(&ctx, &domain_params)
            .await?
            .into_iter()
            .map(|domain| as_project(domain).into())
            .collect()
    } else {
        resource
            .list_projects(&ctx, &provider_params)
            .await?
            .into_iter()
            .map(Into::into)
            .collect()
    };

    let (projects, links) = paginate_forward(
        &config,
        &config.resource.list_limit,
        projects,
        &pagination,
        &original_url,
    )?;

    Ok((StatusCode::OK, Json(ProjectList { projects, links })).into_response())
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    use tower_http::trace::TraceLayer;

    use openstack_keystone_core_types::resource::{
        Domain, DomainListParameters, Project as ProviderProject, ProjectListParameters,
    };

    use super::super::openapi_router;
    use crate::api::tests::{get_mocked_state, test_fixture_scoped};
    use crate::api::v3::project::types::{ProjectShort, ProjectShortList};
    use crate::provider::Provider;
    use crate::resource::MockResourceProvider;

    #[tokio::test]
    async fn test_list() {
        let mut resource_mock = MockResourceProvider::default();
        resource_mock
            .expect_list_projects()
            .withf(|_, _: &ProjectListParameters| true)
            .returning(|_, _| {
                Ok(vec![ProviderProject {
                    tags: Default::default(),
                    description: None,
                    domain_id: "did".into(),
                    enabled: true,
                    extra: std::collections::HashMap::new(),
                    id: "p1".into(),
                    name: "p1_name".into(),
                    parent_id: None,
                    is_domain: false,
                    options: Default::default(),
                }])
            });

        let vsc = test_fixture_scoped();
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
                    .extension(vsc)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let res: ProjectShortList = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            vec![ProjectShort {
                domain_id: "did".into(),
                enabled: true,
                id: "p1".into(),
                name: "p1_name".into(),
            }],
            res.projects
        );
    }

    #[tokio::test]
    async fn test_list_qp() {
        let mut resource_mock = MockResourceProvider::default();
        resource_mock
            .expect_list_projects()
            .withf(|_, qp: &ProjectListParameters| qp.name == Some("project_name".into()))
            .returning(|_, _| Ok(Vec::new()));

        let vsc = test_fixture_scoped();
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
                    .uri("/?name=project_name")
                    .extension(vsc)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let _res: ProjectShortList = serde_json::from_slice(&body).unwrap();
    }

    #[tokio::test]
    async fn test_list_is_domain_lists_domains() {
        let mut resource_mock = MockResourceProvider::default();
        resource_mock.expect_list_projects().never();
        resource_mock
            .expect_list_domains()
            .withf(|_, qp: &DomainListParameters| qp.name == Some("dname".into()))
            .returning(|_, _| {
                Ok(vec![Domain {
                    description: None,
                    enabled: true,
                    extra: std::collections::HashMap::new(),
                    id: "d1".into(),
                    name: "dname".into(),
                    options: Default::default(),
                }])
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
                    .uri("/?is_domain=true&name=dname")
                    .extension(test_fixture_scoped())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let res: ProjectShortList = serde_json::from_slice(&body).unwrap();
        assert_eq!(1, res.projects.len());
        assert_eq!("d1", res.projects[0].id);
        assert_eq!("d1", res.projects[0].domain_id);
    }

    #[tokio::test]
    async fn test_list_is_domain_enforces_domain_policy() {
        let mut resource_mock = MockResourceProvider::default();
        resource_mock
            .expect_list_domains()
            .returning(|_, _| Ok(Vec::new()));
        let (state, policy) = crate::api::tests::get_capturing_state(
            Provider::mocked_builder().mock_resource(resource_mock),
        )
        .await;
        let mut api = openapi_router().with_state(state);

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .uri("/?is_domain=true")
                    .extension(test_fixture_scoped())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let names: Vec<_> = policy.calls().into_iter().map(|c| c.policy_name).collect();
        assert_eq!(
            vec![
                "identity/resource/project/list",
                "identity/resource/domain/list"
            ],
            names
        );
    }

    #[tokio::test]
    async fn test_list_unauth() {
        let state = get_mocked_state(Provider::mocked_builder(), false, None).await;

        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);

        let response = api
            .as_service()
            .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_list_not_allowed() {
        let vsc = test_fixture_scoped();
        let state = get_mocked_state(Provider::mocked_builder(), false, None).await;

        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .extension(vsc)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    /// Backend over-fetched (returned `limit + 1 == 2` rows): a `next` link
    /// is produced and the extra row trimmed from the response body.
    #[tokio::test]
    async fn test_list_pagination_link() {
        let mut resource_mock = MockResourceProvider::default();
        resource_mock
            .expect_list_projects()
            .withf(|_, qp: &ProjectListParameters| qp.pagination.limit == Some(1))
            .returning(|_, _| {
                Ok(vec![
                    ProviderProject {
                        tags: Default::default(),
                        domain_id: "did".into(),
                        enabled: true,
                        extra: std::collections::HashMap::new(),
                        id: "p1".into(),
                        name: "p1_name".into(),
                        parent_id: None,
                        is_domain: false,
                        description: None,
                        options: Default::default(),
                    },
                    ProviderProject {
                        tags: Default::default(),
                        domain_id: "did".into(),
                        enabled: true,
                        extra: std::collections::HashMap::new(),
                        id: "p2".into(),
                        name: "p2_name".into(),
                        parent_id: None,
                        is_domain: false,
                        description: None,
                        options: Default::default(),
                    },
                ])
            });

        let vsc = test_fixture_scoped();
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
                    .uri("/?limit=1")
                    .extension(vsc)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let res: ProjectShortList = serde_json::from_slice(&body).unwrap();
        assert_eq!(res.projects.len(), 1);
        assert_eq!(res.projects[0].id, "p1");
        assert!(res.links.is_some());
    }

    /// Backend returned exactly `limit` rows (no over-fetched extra row): no
    /// `next` link should be produced.
    #[tokio::test]
    async fn test_list_pagination_no_false_positive_next() {
        let mut resource_mock = MockResourceProvider::default();
        resource_mock
            .expect_list_projects()
            .withf(|_, qp: &ProjectListParameters| qp.pagination.limit == Some(1))
            .returning(|_, _| {
                Ok(vec![ProviderProject {
                    tags: Default::default(),
                    domain_id: "did".into(),
                    enabled: true,
                    extra: std::collections::HashMap::new(),
                    id: "p1".into(),
                    name: "p1_name".into(),
                    parent_id: None,
                    is_domain: false,
                    description: None,
                    options: Default::default(),
                }])
            });

        let vsc = test_fixture_scoped();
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
                    .uri("/?limit=1")
                    .extension(vsc)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let res: ProjectShortList = serde_json::from_slice(&body).unwrap();
        assert_eq!(res.projects.len(), 1);
        assert_eq!(res.links, None);
    }
}
