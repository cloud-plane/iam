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
//! Get the service catalog.

use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use serde_json::Value;

use openstack_keystone_api_types::v3::auth::AuthCatalog;
use openstack_keystone_core::auth::ExecutionContext;
use openstack_keystone_core_types::auth::{AuthenticationError, ScopeInfo};

use crate::api::{auth::Auth, error::KeystoneApiError};
use crate::keystone::ServiceState;

/// Get the service catalog.
///
/// Returns the catalog of enabled services and endpoints. As in python
/// keystone it requires a project-scoped token (a trust-scoped token is one):
/// any other scope (including an unscoped token, which carries no catalog
/// itself) is rejected with 403.
#[utoipa::path(
    get,
    path = "/",
    responses(
        (status = OK, description = "Service catalog", body = AuthCatalog),
        (status = FORBIDDEN, description = "Token is not project-scoped"),
    ),
    tag="auth"
)]
#[tracing::instrument(
    name = "api::v3::auth::catalog::show",
    level = "debug",
    skip(state, user_auth)
)]
pub(super) async fn show(
    Auth(user_auth): Auth,
    State(state): State<ServiceState>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    // Python keystone: "A project-scoped token is required to produce a
    // service catalog." This is an API contract, not an authorization decision.
    if !matches!(
        user_auth.authorization().map(|a| &a.scope),
        Some(ScopeInfo::Project { .. } | ScopeInfo::TrustProject(_))
    ) {
        return Err(KeystoneApiError::forbidden(
            AuthenticationError::ScopeNotAllowed,
        ));
    }

    state
        .policy_enforcer
        .enforce("identity/auth/catalog/show", &user_auth, Value::Null, None)
        .await?;

    let catalog =
        crate::catalog::response_catalog(&state, &ExecutionContext::from_auth(&state, &user_auth))
            .await?;

    Ok((StatusCode::OK, Json(AuthCatalog { catalog })).into_response())
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use std::sync::Arc;
    use tower::ServiceExt;
    use tower_http::trace::TraceLayer;

    use openstack_keystone_core::auth::ValidatedSecurityContext;
    use openstack_keystone_core_types::auth::*;
    use openstack_keystone_core_types::resource::DomainRef;
    use openstack_keystone_core_types::role::RoleRef;

    use crate::api::tests::{
        get_capturing_state, get_mocked_state, policy_contract, test_fixture_scoped,
    };
    use crate::catalog::MockCatalogProvider;
    use crate::provider::Provider;

    use super::super::openapi_router;
    use super::*;

    fn catalog_mock() -> MockCatalogProvider {
        let mut mock = MockCatalogProvider::default();
        mock.expect_get_catalog()
            .returning(|_exec, _| Ok(Arc::new(Vec::new())));
        mock
    }

    async fn call(auth: bool, policy: bool) -> axum::response::Response {
        let state = get_mocked_state(
            Provider::mocked_builder().mock_catalog(catalog_mock()),
            policy,
            None,
        )
        .await;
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
    async fn test_show() {
        let response = call(true, true).await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let res: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(res["catalog"], serde_json::json!([]));
    }

    /// Only a project-scoped token may fetch the catalog (python keystone).
    #[tokio::test]
    async fn test_show_not_project_scoped() {
        let state = get_mocked_state(Provider::mocked_builder(), true, None).await;
        let domain = DomainRef {
            id: "domain_id".into(),
            name: "domain_name".into(),
            enabled: true,
        };
        for scope in [
            ScopeInfo::Unscoped,
            ScopeInfo::Domain(domain),
            ScopeInfo::System(Default::default()),
        ] {
            let authz = AuthzInfoBuilder::default()
                .scope(scope)
                .roles(vec![RoleRef {
                    domain_id: None,
                    id: "role".into(),
                    name: Some("unrelated".into()),
                }])
                .build()
                .unwrap();
            let sc = SecurityContext::test_build()
                .authentication_context(AuthenticationContext::Password)
                .principal(PrincipalInfo {
                    identity: IdentityInfo::User(
                        UserIdentityInfoBuilder::default()
                            .user_id("uid")
                            .user(
                                openstack_keystone_core_types::identity::UserResponseBuilder::default()
                                    .id("uid")
                                    .domain_id("domain_id")
                                    .enabled(true)
                                    .name("testuser")
                                    .build()
                                    .unwrap(),
                            )
                            .user_domain(DomainRef {
                                id: "domain_id".into(),
                                name: "domain_name".into(),
                                enabled: true,
                            })
                            .build()
                            .unwrap(),
                    ),
                })
                .authorization(authz)
                .build();
            let mut api = openapi_router()
                .layer(TraceLayer::new_for_http())
                .with_state(state.clone());
            let response = api
                .as_service()
                .oneshot(
                    Request::builder()
                        .uri("/")
                        .extension(ValidatedSecurityContext::test_new(sc))
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
    }

    #[tokio::test]
    async fn test_show_policy_input_contract() {
        let (state, policy) =
            get_capturing_state(Provider::mocked_builder().mock_catalog(catalog_mock())).await;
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
        assert_eq!(calls[0].policy_name, "identity/auth/catalog/show");
        assert!(calls[0].target.is_null());
        policy_contract::assert_existing_presence(&calls[0].existing, false);
        policy_contract::assert_no_secrets(&calls[0].target);
    }

    #[tokio::test]
    async fn test_show_not_allowed() {
        let response = call(true, false).await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_show_unauth() {
        let response = call(false, false).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}
