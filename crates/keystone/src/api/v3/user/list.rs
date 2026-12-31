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

use axum::{
    Json,
    extract::{OriginalUri, Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use openstack_keystone_core::auth::ValidatedSecurityContext;
use openstack_keystone_core::policy_grants::Place;
use openstack_keystone_core_types::auth::RequestTarget;
use validator::Validate;

use openstack_keystone_api_types::PaginationQuery;
use openstack_keystone_core_types::ListPagination;

use super::types::{User, UserList, UserListParameters};
use crate::api::auth::TargetedAuth;
use crate::api::common::{paginate_forward, with_self_link};
use crate::api::error::KeystoneApiError;
use crate::api::target::enforce_at;
use crate::keystone::ServiceState;
use openstack_keystone_core::auth::ExecutionContext;

/// Apply the requested target to the listing and tell where the listed
/// users sit.
///
/// `target` names the parent of the listed users, so it becomes the domain
/// filter: what the policy allows for the domain must be what is listed.
pub(crate) fn apply_target(
    target: Option<&RequestTarget>,
    domain_id: &mut Option<String>,
) -> Result<Vec<Place>, KeystoneApiError> {
    let refused = |msg: &str| Err(KeystoneApiError::BadRequest(msg.into()));
    Ok(match target {
        Some(RequestTarget::Project(_)) => {
            return refused("users belong to a domain, not to a project");
        }
        Some(RequestTarget::Domain(id)) => {
            if domain_id.as_ref().is_some_and(|domain| domain != id) {
                return refused("domain_id differs from OpenStack-Target");
            }
            *domain_id = Some(id.clone());
            vec![Place::Domain(id.clone())]
        }
        // Only the system counts for a global query.
        Some(RequestTarget::System) => vec![Place::System],
        None => domain_id.iter().cloned().map(Place::Domain).collect(),
    })
}

/// Enforce `identity/user/list` on the query the listing runs with.
pub(crate) async fn authorize(
    state: &ServiceState,
    subject: &ValidatedSecurityContext,
    places: &[Place],
    query: serde_json::Value,
) -> Result<(), KeystoneApiError> {
    enforce_at(
        state,
        subject,
        places,
        "identity/user/list",
        serde_json::json!({ "user": query }),
        None,
    )
    .await
}

/// List users
#[utoipa::path(
    get,
    path = "/",
    params(UserListParameters, PaginationQuery),
    description = "List users",
    responses(
        (status = OK, description = "List of users", body = UserList),
        (status = 500, description = "Internal error", example = json!(KeystoneApiError::InternalError(String::from("id = 1"))))
    ),
    tag="users"
)]
#[tracing::instrument(name = "api::user_list", level = "debug", skip(state))]
pub(super) async fn list(
    TargetedAuth {
        subject: user_auth,
        target,
    }: TargetedAuth,
    OriginalUri(original_url): OriginalUri,
    Query(mut query): Query<UserListParameters>,
    Query(pagination): Query<PaginationQuery>,
    State(state): State<ServiceState>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    query.validate()?;
    let places = apply_target(target.as_ref(), &mut query.domain_id)?;
    authorize(&state, &user_auth, &places, serde_json::to_value(&query)?).await?;

    let config = state.config_manager.config.read().await;
    let mut provider_params =
        openstack_keystone_core_types::identity::UserListParameters::from(query);
    provider_params.pagination = ListPagination {
        // v3 stays python-keystone compatible: forward-only, no page_reverse.
        limit: config.resolve_list_limit(&config.identity.list_limit, pagination.limit),
        marker: pagination.marker.clone(),
        page_reverse: false,
    };

    let users: Vec<User> = state
        .provider
        .get_identity_provider()
        .list_users(
            &ExecutionContext::from_auth(&state, &user_auth),
            &provider_params,
        )
        .await?
        .into_iter()
        .map(
            |user: openstack_keystone_core_types::identity::UserResponse| {
                with_self_link(User::from(user), &original_url)
            },
        )
        .collect();

    let (users, links) = paginate_forward(
        &config,
        &config.identity.list_limit,
        users,
        &pagination,
        &original_url,
    )?;

    Ok((StatusCode::OK, Json(UserList { users, links })).into_response())
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt; // for `collect`
    use tower::ServiceExt; // for `call`, `oneshot`, and `ready`
    use tower_http::trace::TraceLayer;

    use openstack_keystone_core_types::identity::{UserListParameters, UserResponseBuilder};

    use openstack_keystone_core::policy_grants::Place;
    use openstack_keystone_core_types::auth::RequestTarget;

    use super::super::openapi_router;
    use super::apply_target;
    use crate::api::tests::{get_mocked_state, test_fixture_scoped, test_fixture_scopeless};
    use crate::api::v3::user::types::{UserBuilder as ApiUser, UserList};
    use crate::assignment::MockAssignmentProvider;
    use crate::identity::MockIdentityProvider;
    use crate::provider::Provider;
    use crate::resource::MockResourceProvider;

    /// A query on the system names it as the place of the listed users.
    #[test]
    fn test_apply_target_system() {
        let mut domain_id = None;
        let places = apply_target(Some(&RequestTarget::System), &mut domain_id).unwrap();
        assert_eq!(places, [Place::System]);
        assert_eq!(domain_id, None);
    }

    #[tokio::test]
    async fn test_list() {
        let mut identity_mock = MockIdentityProvider::default();
        identity_mock
            .expect_list_users()
            .withf(|_, _: &UserListParameters| true)
            .returning(|_, _| {
                Ok(vec![
                    UserResponseBuilder::default()
                        .id("1")
                        .domain_id("user_domain_id")
                        .enabled(true)
                        .name("2")
                        .build()
                        .unwrap(),
                ])
            });

        let vsc = test_fixture_scoped();
        let state = get_mocked_state(
            Provider::mocked_builder().mock_identity(identity_mock),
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
        let res: UserList = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            vec![
                ApiUser::default()
                    .id("1")
                    .links(openstack_keystone_api_types::ResourceLinks::new(
                        "/v3/users/1".into()
                    ))
                    .name("2")
                    .domain_id("user_domain_id")
                    .enabled(true)
                    .build()
                    .unwrap()
            ],
            res.users
        );
    }

    #[tokio::test]
    async fn test_list_qp() {
        let mut identity_mock = MockIdentityProvider::default();
        identity_mock
            .expect_list_users()
            .withf(|_, qp: &UserListParameters| {
                qp.domain_id == Some("domain".into()) && qp.name == Some("name".into())
            })
            .returning(|_, _| Ok(Vec::new()));

        let vsc = test_fixture_scoped();
        let state = get_mocked_state(
            Provider::mocked_builder().mock_identity(identity_mock),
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
                    .uri("/?domain_id=domain&name=name")
                    .extension(vsc)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::OK);

        let body = response.into_body().collect().await.unwrap().to_bytes();
        let _res: UserList = serde_json::from_slice(&body).unwrap();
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
    async fn test_list_policy_denied() {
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
    /// is produced and the extra row trimmed from the response body. v3
    /// never emits a `previous` link.
    #[tokio::test]
    async fn test_list_pagination_link() {
        let mut identity_mock = MockIdentityProvider::default();
        identity_mock
            .expect_list_users()
            .withf(|_, qp: &UserListParameters| qp.pagination.limit == Some(1))
            .returning(|_, _| {
                Ok(vec![
                    UserResponseBuilder::default()
                        .id("1")
                        .domain_id("did")
                        .enabled(true)
                        .name("a")
                        .build()
                        .unwrap(),
                    UserResponseBuilder::default()
                        .id("2")
                        .domain_id("did")
                        .enabled(true)
                        .name("b")
                        .build()
                        .unwrap(),
                ])
            });

        let vsc = test_fixture_scoped();
        let state = get_mocked_state(
            Provider::mocked_builder().mock_identity(identity_mock),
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
        let res: UserList = serde_json::from_slice(&body).unwrap();
        assert_eq!(res.users.len(), 1);
        assert_eq!(res.users[0].id, "1");
        assert!(res.links.is_some());
        assert_eq!(res.links.as_ref().unwrap().len(), 1);
        assert_eq!(res.links.as_ref().unwrap()[0].rel, "next");
    }

    /// Backend returned exactly `limit` rows (no over-fetched extra row): no
    /// `next` link should be produced. This is the false-positive the
    /// over-fetch design fixes vs the old `returned_count >= limit`
    /// heuristic.
    #[tokio::test]
    async fn test_list_pagination_no_false_positive_next() {
        let mut identity_mock = MockIdentityProvider::default();
        identity_mock
            .expect_list_users()
            .withf(|_, qp: &UserListParameters| qp.pagination.limit == Some(1))
            .returning(|_, _| {
                Ok(vec![
                    UserResponseBuilder::default()
                        .id("1")
                        .domain_id("did")
                        .enabled(true)
                        .name("a")
                        .build()
                        .unwrap(),
                ])
            });

        let vsc = test_fixture_scoped();
        let state = get_mocked_state(
            Provider::mocked_builder().mock_identity(identity_mock),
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
        let res: UserList = serde_json::from_slice(&body).unwrap();
        assert_eq!(res.users.len(), 1);
        assert_eq!(res.links, None);
    }

    /// The `domain_id` the listing was authorized and filtered with for a
    /// request of a scope-less token, or the status refusing it.
    async fn scopeless(target: Option<&str>, uri: &str) -> (StatusCode, Option<Option<String>>) {
        let mut identity_mock = MockIdentityProvider::default();
        let listed = std::sync::Arc::new(std::sync::Mutex::new(None));
        let seen = listed.clone();
        identity_mock
            .expect_list_users()
            .returning(move |_, qp: &UserListParameters| {
                *seen.lock().unwrap() = Some(qp.domain_id.clone());
                Ok(Vec::new())
            });
        identity_mock
            .expect_list_groups_of_user()
            .returning(|_, _| Ok(Vec::new()));
        let mut assignment_mock = MockAssignmentProvider::default();
        assignment_mock
            .expect_list_user_roles_on_targets()
            .returning(|_, _, _| Ok(Default::default()));
        let mut resource_mock = MockResourceProvider::default();
        resource_mock
            .expect_list_domains()
            .returning(|_, _| Ok(Vec::new()));

        let state = get_mocked_state(
            Provider::mocked_builder()
                .mock_identity(identity_mock)
                .mock_assignment(assignment_mock)
                .mock_resource(resource_mock),
            true,
            None,
        )
        .await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);

        let mut request = Request::builder()
            .uri(uri)
            .extension(test_fixture_scopeless());
        if let Some(target) = target {
            request = request.header("OpenStack-Target", target);
        }
        let response = api
            .as_service()
            .oneshot(request.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let listed = listed.lock().unwrap().clone();
        (response.status(), listed)
    }

    // The roles on the target are not bound before the policy: the subject
    // here holds none and still reaches it.
    #[tokio::test]
    async fn test_list_target_header_filters() {
        assert_eq!(
            scopeless(Some("domain=\"d1\""), "/").await,
            (StatusCode::OK, Some(Some("d1".into())))
        );
        assert_eq!(
            scopeless(Some("domain=\"d1\""), "/?domain_id=d1").await,
            (StatusCode::OK, Some(Some("d1".into())))
        );
        assert_eq!(
            scopeless(Some("system-scope=\"all\""), "/").await,
            (StatusCode::OK, Some(None))
        );
        assert_eq!(
            scopeless(None, "/?domain_id=d2").await,
            (StatusCode::OK, Some(Some("d2".into())))
        );
    }

    #[tokio::test]
    async fn test_list_target_header_refused() {
        // Another domain than the one filtered by, and a parent no user has.
        assert_eq!(
            scopeless(Some("domain=\"d1\""), "/?domain_id=d2").await,
            (StatusCode::BAD_REQUEST, None)
        );
        assert_eq!(
            scopeless(Some("project=\"p1\""), "/").await,
            (StatusCode::BAD_REQUEST, None)
        );
    }
}
