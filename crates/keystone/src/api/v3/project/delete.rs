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
//! # Delete project API
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use openstack_keystone_core::policy::policy_object;

use super::domain::ExistingEntity;
use crate::api::auth::Auth;
use crate::api::error::KeystoneApiError;
use crate::keystone::ServiceState;
use openstack_keystone_core::auth::ExecutionContext;

/// Delete project by ID.
#[utoipa::path(
    delete,
    path = "/{project_id}",
    params(),
    responses(
        (status = 204, description = "Deleted"),
        (status = 404, description = "Project not found", example = json!(KeystoneApiError::NotFound(String::from("id = 1"))))
    ),
    tag="projects"
)]
#[tracing::instrument(name = "api::v3::project::delete", level = "debug", skip(state))]
pub async fn remove(
    Auth(user_auth): Auth,
    Path(id): Path<String>,
    State(state): State<ServiceState>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    let current = super::domain::get_project_or_domain(
        &state,
        &ExecutionContext::from_auth(&state, &user_auth),
        &id,
    )
    .await?;

    let ctx = ExecutionContext::from_auth(&state, &user_auth);
    let resource = state.provider.get_resource_provider();
    match current {
        // A project acting as a domain is a domain: the domain API rules
        // apply.
        Some(ExistingEntity::Domain(current)) => {
            state
                .policy_enforcer
                .enforce_serialized(
                    "identity/resource/domain/delete",
                    &user_auth,
                    &serde_json::Value::Null,
                    Some(&policy_object!({"domain": current})),
                )
                .await?;
            resource.delete_domain(&ctx, &id).await?;
            Ok((StatusCode::NO_CONTENT).into_response())
        }
        other => {
            let current = match other {
                Some(ExistingEntity::Project(project)) => Some(project),
                _ => None,
            };
            state
                .policy_enforcer
                .enforce_serialized(
                    "identity/resource/project/delete",
                    &user_auth,
                    &serde_json::Value::Null,
                    Some(&policy_object!({"project": current})),
                )
                .await?;
            if current.is_none() {
                return Err(KeystoneApiError::NotFound {
                    resource: "project".to_string(),
                    identifier: id,
                });
            }
            resource.delete_project(&ctx, &id).await?;
            Ok((StatusCode::NO_CONTENT).into_response())
        }
    }
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use tower::ServiceExt; // for `call`, `oneshot`, and `ready`
    use tower_http::trace::TraceLayer;
    use tracing_test::traced_test;

    use openstack_keystone_core_types::resource as provider_types;

    use super::super::openapi_router;
    use crate::api::tests::{get_mocked_state, test_fixture_scoped};
    use crate::provider::Provider;
    use crate::resource::MockResourceProvider;

    #[tokio::test]
    #[traced_test]
    async fn test_delete() {
        let mut provider = Provider::mocked_builder();
        let mut mock = MockResourceProvider::default();
        mock.expect_get_domain().returning(|_, _| Ok(None));
        mock.expect_get_domain().returning(|_, _| Ok(None));
        mock.expect_get_project()
            .withf(|_, id: &'_ str| id == "foo")
            .returning(|_, _| Ok(None));
        mock.expect_get_project()
            .withf(|_, id: &'_ str| id == "bar")
            .returning(|_, _| {
                Ok(Some(provider_types::Project {
                    id: "id".into(),
                    domain_id: "did".into(),
                    ..Default::default()
                }))
            });
        mock.expect_delete_project()
            .withf(|_, id: &'_ str| id == "bar")
            .returning(|_, _| Ok(()));

        provider = provider.mock_resource(mock);
        let vsc = test_fixture_scoped();
        let state = get_mocked_state(provider, true, None).await;

        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state.clone());

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .method("DELETE")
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
                    .method("DELETE")
                    .uri("/bar")
                    .extension(vsc)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::NO_CONTENT);
    }

    #[tokio::test]
    async fn test_delete_not_found_not_allowed() {
        let mut provider = Provider::mocked_builder();
        let mut mock = MockResourceProvider::default();
        mock.expect_get_domain().returning(|_, _| Ok(None));
        mock.expect_get_domain().returning(|_, _| Ok(None));
        mock.expect_get_project()
            .withf(|_, id: &'_ str| id == "foo")
            .returning(|_, _| Ok(None));

        provider = provider.mock_resource(mock);
        let vsc = test_fixture_scoped();
        let state = get_mocked_state(provider, false, None).await;

        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .method("DELETE")
                    .uri("/foo")
                    .extension(vsc)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    /// A domain addressed through the project API is checked with the domain
    /// policy only: the project policy must never see the project view.
    #[tokio::test]
    async fn test_delete_domain_uses_domain_policy() {
        use crate::api::tests::get_capturing_state;

        let mut resource_mock = MockResourceProvider::default();
        resource_mock
            .expect_get_project()
            .returning(|_, _| Ok(None));
        resource_mock.expect_get_domain().returning(|_, _| {
            Ok(Some(openstack_keystone_core_types::resource::Domain {
                id: "did".into(),
                name: "name".into(),
                enabled: true,
                ..Default::default()
            }))
        });
        resource_mock
            .expect_delete_domain()
            .returning(|_, _| Ok(()));

        let (state, policy) =
            get_capturing_state(Provider::mocked_builder().mock_resource(resource_mock)).await;
        let mut api = openapi_router().with_state(state);

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .uri("/did")
                    .method("DELETE")
                    .extension(test_fixture_scoped())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert!(response.status().is_success(), "{}", response.status());

        let calls = policy.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].policy_name, "identity/resource/domain/delete");
        let existing = calls[0].existing.as_ref().unwrap();
        crate::api::tests::policy_contract::assert_object_keys(existing, &["domain"]);
    }
}
