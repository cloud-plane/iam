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
//! Get available domain scopes.

use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use serde_json::Value;
use std::collections::HashSet;

use openstack_keystone_core::auth::ExecutionContext;
use openstack_keystone_core_types::assignment::{AssignmentType, RoleAssignmentListParameters};
use openstack_keystone_core_types::resource::DomainListParametersBuilder;

use crate::api::v3::domain::types::DomainShortList;
use crate::api::{auth::Auth, error::KeystoneApiError};
use crate::keystone::ServiceState;

/// Get available domain scopes.
///
/// This call returns the list of domains that are available to be scoped to
/// based on the X-Auth-Token provided in the request.
#[utoipa::path(
    get,
    path = "/",
    responses(
        (status = OK, description = "Domain list", body = DomainShortList),
    ),
    tag="auth"
)]
#[tracing::instrument(
    name = "api::v3::auth::domain::list",
    level = "debug",
    skip(state, user_auth)
)]
pub(super) async fn list(
    Auth(user_auth): Auth,
    State(state): State<ServiceState>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    state
        .policy_enforcer
        .enforce("identity/auth/domain/list", &user_auth, Value::Null, None)
        .await?;

    let exec = ExecutionContext::from_auth(&state, &user_auth);
    // Untargeted (`user_id`-only) listing keyed on the authenticated user's own
    // assignments (direct and through groups), not on the token scope.
    let domain_ids: HashSet<String> = state
        .provider
        .get_assignment_provider()
        .list_role_assignments(
            &exec,
            &RoleAssignmentListParameters {
                user_id: Some(user_auth.principal().get_user_id().clone()),
                effective: Some(true),
                include_names: Some(false),
                resolve_implied_roles: false,
                ..Default::default()
            },
        )
        .await?
        .into_iter()
        .filter(|assignment| {
            assignment.r#type == AssignmentType::UserDomain
                || assignment.r#type == AssignmentType::GroupDomain
        })
        .map(|assignment| assignment.target_id.clone())
        .collect();

    let domains = if domain_ids.is_empty() {
        vec![]
    } else {
        state
            .provider
            .get_resource_provider()
            .list_domains(
                &exec,
                &DomainListParametersBuilder::default()
                    .ids(Some(domain_ids))
                    .build()?,
            )
            .await?
            .into_iter()
            .map(Into::into)
            .collect()
    };

    Ok((
        StatusCode::OK,
        Json(DomainShortList {
            domains,
            links: None,
        }),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use std::collections::HashSet;
    use tower::ServiceExt;
    use tower_http::trace::TraceLayer;

    use openstack_keystone_core_types::assignment::*;
    use openstack_keystone_core_types::resource::{DomainBuilder, DomainListParameters};

    use crate::api::tests::{
        get_capturing_state, get_mocked_state, policy_contract, test_fixture_scoped,
    };
    use crate::api::v3::domain::types::DomainShort;
    use crate::assignment::MockAssignmentProvider;
    use crate::provider::Provider;
    use crate::resource::MockResourceProvider;

    use super::super::openapi_router;
    use super::*;

    fn assignment(target: &str, r#type: AssignmentType) -> Assignment {
        Assignment {
            role_id: "role_id".into(),
            role_name: Some("rn".into()),
            actor_id: "actor".into(),
            target_id: target.into(),
            r#type,
            inherited: false,
            implied_via: None,
        }
    }

    async fn call(
        provider: crate::provider::ProviderBuilder,
        auth: bool,
        policy: bool,
    ) -> axum::response::Response {
        let state = get_mocked_state(provider, policy, None).await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);
        let mut req = Request::builder().uri("/");
        if auth {
            req = req.extension(test_fixture_scoped());
        }
        api.as_service()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn test_list() {
        let mut assignment_mock = MockAssignmentProvider::default();
        assignment_mock
            .expect_list_role_assignments()
            .withf(|_exec, params: &RoleAssignmentListParameters| {
                params.user_id.as_ref().is_some_and(|x| x == "uid")
                    && params.effective.is_some_and(|x| x)
                    && params.include_names.is_some_and(|x| !x)
            })
            .returning(|_exec, _| {
                Ok(vec![
                    assignment("d1", AssignmentType::UserDomain),
                    assignment("d2", AssignmentType::GroupDomain),
                    assignment("p1", AssignmentType::UserProject),
                ])
            });
        let mut resource_mock = MockResourceProvider::default();
        resource_mock
            .expect_list_domains()
            .withf(|_exec, params: &DomainListParameters| {
                params
                    .ids
                    .as_ref()
                    .is_some_and(|x| *x == HashSet::from(["d1".to_string(), "d2".to_string()]))
            })
            .returning(|_exec, _| {
                Ok(["d1", "d2"]
                    .into_iter()
                    .map(|id| {
                        DomainBuilder::default()
                            .id(id)
                            .name(format!("{id}_name"))
                            .enabled(true)
                            .build()
                            .unwrap()
                    })
                    .collect())
            });

        let response = call(
            Provider::mocked_builder()
                .mock_assignment(assignment_mock)
                .mock_resource(resource_mock),
            true,
            true,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let res: DomainShortList = serde_json::from_slice(&body).unwrap();
        let mut domains = res.domains;
        domains.sort_by(|a, b| a.id.cmp(&b.id));
        assert_eq!(
            vec![
                DomainShort {
                    enabled: true,
                    id: "d1".into(),
                    name: "d1_name".into(),
                },
                DomainShort {
                    enabled: true,
                    id: "d2".into(),
                    name: "d2_name".into(),
                },
            ],
            domains
        );
    }

    /// No domain assignments: the resource provider is never queried.
    #[tokio::test]
    async fn test_list_empty() {
        let mut assignment_mock = MockAssignmentProvider::default();
        assignment_mock
            .expect_list_role_assignments()
            .returning(|_, _| Ok(vec![assignment("p1", AssignmentType::UserProject)]));

        let response = call(
            Provider::mocked_builder().mock_assignment(assignment_mock),
            true,
            true,
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let res: DomainShortList = serde_json::from_slice(&body).unwrap();
        assert!(res.domains.is_empty());
    }

    /// Gate B2: `identity/auth/domain/list.rego` documents a list request
    /// without query parameters: `input.target = null`, `input.existing =
    /// null`. The listing is keyed on the caller's own assignments, so the
    /// caller identity comes from `input.credentials` only.
    #[tokio::test]
    async fn test_list_policy_input_contract() {
        let mut assignment_mock = MockAssignmentProvider::default();
        assignment_mock
            .expect_list_role_assignments()
            .returning(|_, _| Ok(vec![]));

        let (state, policy) =
            get_capturing_state(Provider::mocked_builder().mock_assignment(assignment_mock)).await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);

        let response = api
            .as_service()
            .oneshot(
                Request::builder()
                    .uri("/")
                    .extension(test_fixture_scoped())
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);

        let calls = policy.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].policy_name, "identity/auth/domain/list");
        assert!(calls[0].target.is_null());
        policy_contract::assert_existing_presence(&calls[0].existing, false);
        policy_contract::assert_no_secrets(&calls[0].target);
    }

    #[tokio::test]
    async fn test_list_not_allowed() {
        let response = call(Provider::mocked_builder(), true, false).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_list_unauth() {
        let response = call(Provider::mocked_builder(), false, false).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}
