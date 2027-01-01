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

use axum::{
    Json,
    extract::{OriginalUri, Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
};
use std::sync::Arc;

use openstack_keystone_core::policy_grants::{Facts, Place};
use openstack_keystone_core_types::auth::RequestTarget;
use tokio::sync::Mutex;
use validator::Validate;

use openstack_keystone_api_types::PaginationQuery;
use openstack_keystone_core::auth::ExecutionContext;
use openstack_keystone_core_types::ListPagination;

use crate::api::auth::TargetedAuth;
use crate::api::common::{collect_authorized_page, paginate_forward_filtered, with_self_link};
use crate::api::error::KeystoneApiError;
use crate::api::target::{enforce_existing, facts_at};
use crate::api::v3::user::types::{User, UserList, UserListParameters};
use crate::keystone::ServiceState;

/// List users in a group.
///
/// Two-phase policy check (security model I8): `identity/group/user/list` is
/// enforced against the group first, then **every** returned user is
/// individually re-checked against `identity/user/show`, dropping the ones the
/// caller may not read.
#[utoipa::path(
    get,
    path = "/",
    operation_id = "/groups/group_id/users:list",
    params(
        ("group_id" = String, Path, description = "The group ID."),
        UserListParameters,
        PaginationQuery
    ),
    responses(
        (status = OK, description = "List of users in the group", body = UserList),
        (status = 404, description = "Group not found"),
        (status = 401, description = "Unauthorized"),
        (status = 403, description = "Forbidden")
    ),
    security(("x-auth" = [])),
    tag = "groups"
)]
#[tracing::instrument(name = "api::group_user_list", level = "debug", skip(state, user_auth))]
pub(super) async fn list(
    TargetedAuth {
        subject: user_auth,
        target,
    }: TargetedAuth,
    OriginalUri(original_url): OriginalUri,
    Path(group_id): Path<String>,
    Query(query): Query<UserListParameters>,
    Query(pagination): Query<PaginationQuery>,
    State(state): State<ServiceState>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    query.validate()?;
    let exec_ctx = ExecutionContext::from_auth(&state, &user_auth);
    let group = state
        .provider
        .get_identity_provider()
        .get_group(&exec_ctx, &group_id)
        .await?;

    enforce_existing(
        &state,
        &user_auth,
        target.as_ref(),
        group
            .as_ref()
            .map(|group| Place::Domain(group.domain_id.clone())),
        "identity/group/user/list",
        serde_json::json!({"group": group}),
    )
    .await?;
    if group.is_none() {
        return Err(KeystoneApiError::NotFound {
            resource: "group".into(),
            identifier: group_id,
        });
    }

    let config = state.config_manager.config.read().await;
    let mut base_params = openstack_keystone_core_types::identity::UserListParameters::from(query);
    base_params.group_id = Some(group_id);
    let limit = config.resolve_list_limit(&config.identity.list_limit, pagination.limit);

    let identity = state.provider.get_identity_provider();
    let exec = &exec_ctx;
    let state = &state;
    let auth = &user_auth;
    let requested = target.as_ref();
    // Roles are read once per place, not once per member.
    let cache: Mutex<Vec<(Place, Arc<Facts>)>> = Mutex::default();
    let cache = &cache;

    let page = collect_authorized_page(
        limit,
        pagination.marker.clone(),
        |marker| {
            let mut params = base_params.clone();
            params.pagination = ListPagination {
                limit,
                marker,
                page_reverse: false,
            };
            async move {
                Ok(identity
                    .list_users(exec, &params)
                    .await?
                    .into_iter()
                    .map(User::from)
                    .collect())
            }
        },
        |item: User| async move {
            // Every user is read where it sits. A user elsewhere than the
            // requested domain is not listed, it is not an error.
            let place = Place::Domain(item.domain_id.clone());
            if matches!(requested, Some(RequestTarget::Domain(id)) if Place::Domain(id.clone()) != place)
            {
                return Ok(None);
            }
            let loaded = match requested {
                Some(RequestTarget::System) => Place::System,
                _ => place,
            };
            let facts = {
                let mut cache = cache.lock().await;
                match cache.iter().find(|(place, _)| *place == loaded) {
                    Some((_, facts)) => facts.clone(),
                    None => {
                        let facts = Arc::new(
                            facts_at(state, auth, std::slice::from_ref(&loaded)).await?,
                        );
                        cache.push((loaded, facts.clone()));
                        facts
                    }
                }
            };
            match state
                .policy_enforcer
                .enforce_with_facts(
                    "identity/user/show",
                    auth,
                    &facts,
                    serde_json::Value::Null,
                    Some(serde_json::json!({"user": &item})),
                )
                .await
                .map_err(KeystoneApiError::from)
            {
                Ok(_) => Ok(Some(item)),
                Err(KeystoneApiError::Forbidden { .. }) => Ok(None),
                Err(err) => Err(err),
            }
        },
    )
    .await?;

    let (users, links) = paginate_forward_filtered(
        &config,
        &config.identity.list_limit,
        page,
        &pagination,
        &original_url,
    )?;

    let users = users
        .into_iter()
        .map(|user| with_self_link(user, &original_url))
        .collect();

    Ok((StatusCode::OK, Json(UserList { users, links })).into_response())
}

#[cfg(test)]
mod tests {
    use crate::api::target::testing::{scopeless_state, send};
    use crate::assignment::MockAssignmentProvider;
    use crate::resource::MockResourceProvider;
    use axum::{
        body::Body,
        http::{Request, StatusCode},
    };
    use http_body_util::BodyExt; // for `collect`
    use serde_json::Value;
    use tower::ServiceExt; // for `call`, `oneshot`, and `ready`
    use tower_http::trace::TraceLayer;

    use openstack_keystone_core::policy::{PolicyError, PolicyEvaluationResult};
    use openstack_keystone_core_types::identity::{
        Group, UserListParameters, UserResponse, UserResponseBuilder,
    };

    use super::super::super::openapi_router;
    use crate::api::tests::{
        get_capturing_state, get_mocked_state, get_state_with_mock_policy, policy_contract,
        test_fixture_scoped,
    };
    use crate::api::v3::user::types::UserList;
    use crate::identity::MockIdentityProvider;
    use crate::policy::MockPolicy;
    use crate::provider::Provider;

    fn user(id: &str, domain_id: &str) -> UserResponse {
        UserResponseBuilder::default()
            .id(id)
            .domain_id(domain_id)
            .enabled(true)
            .name(id)
            .build()
            .unwrap()
    }

    fn identity(group_found: bool, users: Vec<UserResponse>) -> MockIdentityProvider {
        let mut mock = MockIdentityProvider::default();
        mock.expect_get_group().returning(move |_, _| {
            Ok(group_found.then(|| Group {
                id: "g".into(),
                name: "group".into(),
                domain_id: "did".into(),
                ..Default::default()
            }))
        });
        mock.expect_list_users()
            .withf(|_, qp: &UserListParameters| qp.group_id.as_deref() == Some("g"))
            .returning(move |_, _| Ok(users.clone()));
        mock
    }

    fn request(authenticated: bool) -> Request<Body> {
        let mut req = Request::builder().uri("/g/users");
        if authenticated {
            req = req.extension(test_fixture_scoped());
        }
        req.body(Body::empty()).unwrap()
    }

    #[tokio::test]
    async fn test_list() {
        let state = get_mocked_state(
            Provider::mocked_builder()
                .mock_identity(identity(true, vec![user("u1", "did"), user("u2", "did")])),
            true,
            None,
        )
        .await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);
        let response = api.as_service().oneshot(request(true)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let res: UserList = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            res.users.into_iter().map(|u| u.id).collect::<Vec<_>>(),
            vec!["u1", "u2"]
        );
    }

    /// `links.self` follows the API version the request was received on.
    #[tokio::test]
    async fn test_list_links_follow_request_version() {
        let state = get_mocked_state(
            Provider::mocked_builder().mock_identity(identity(true, vec![user("u1", "did")])),
            true,
            None,
        )
        .await;
        let mut api = utoipa_axum::router::OpenApiRouter::new()
            .nest("/v4/groups", openapi_router())
            .layer(TraceLayer::new_for_http())
            .with_state(state);
        let mut req = request(true);
        *req.uri_mut() = "/v4/groups/g/users".parse().unwrap();
        let response = api.as_service().oneshot(req).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let res: UserList = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            res.users[0].links.as_ref().map(|l| l.self_link.as_str()),
            Some("/v4/users/u1")
        );
    }

    #[tokio::test]
    async fn test_list_unauth() {
        let state = get_mocked_state(
            Provider::mocked_builder().mock_identity(identity(true, vec![])),
            true,
            None,
        )
        .await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);
        let response = api.as_service().oneshot(request(false)).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_list_forbidden() {
        let state = get_mocked_state(
            Provider::mocked_builder().mock_identity(identity(true, vec![])),
            false,
            None,
        )
        .await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);
        let response = api.as_service().oneshot(request(true)).await.unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_list_group_not_found() {
        let state = get_mocked_state(
            Provider::mocked_builder().mock_identity(identity(false, vec![])),
            true,
            None,
        )
        .await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);
        let response = api.as_service().oneshot(request(true)).await.unwrap();
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
    }

    /// Security model I8: every member is re-checked against
    /// `identity/user/show` and unreadable ones are dropped.
    #[tokio::test]
    async fn test_list_drops_users_denied_by_show_policy() {
        let mut policy = MockPolicy::default();
        policy
            .expect_enforce_with_facts()
            .returning(|policy_name, _, _, _, existing| {
                let hidden = policy_name == "identity/user/show"
                    && existing
                        .as_ref()
                        .and_then(|v| v.pointer("/user/id"))
                        .and_then(serde_json::Value::as_str)
                        == Some("hidden");
                if hidden {
                    Err(PolicyError::Forbidden(PolicyEvaluationResult::forbidden()))
                } else {
                    Ok(PolicyEvaluationResult::allowed_admin())
                }
            });
        let state = get_state_with_mock_policy(
            Provider::mocked_builder().mock_identity(identity(
                true,
                vec![user("visible", "did"), user("hidden", "other")],
            )),
            policy,
        )
        .await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);
        let response = api.as_service().oneshot(request(true)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let res: UserList = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            res.users.into_iter().map(|u| u.id).collect::<Vec<_>>(),
            vec!["visible"]
        );
    }

    /// A non-`Forbidden` policy failure is propagated, not treated as a drop.
    #[tokio::test]
    async fn test_list_propagates_policy_error() {
        let mut policy = MockPolicy::default();
        policy
            .expect_enforce_with_facts()
            .returning(|policy_name, _, _, _, _| {
                if policy_name == "identity/user/show" {
                    Err(PolicyError::Dummy)
                } else {
                    Ok(PolicyEvaluationResult::allowed_admin())
                }
            });
        let state = get_state_with_mock_policy(
            Provider::mocked_builder().mock_identity(identity(true, vec![user("u1", "did")])),
            policy,
        )
        .await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);
        let response = api.as_service().oneshot(request(true)).await.unwrap();
        assert_eq!(response.status(), StatusCode::INTERNAL_SERVER_ERROR);
    }

    /// Gate B2: the group is keyed under `existing`, the target is null; each
    /// member is checked with the user under `existing`.
    #[tokio::test]
    async fn test_list_policy_input_contract() {
        let (state, policy) = get_capturing_state(
            Provider::mocked_builder().mock_identity(identity(true, vec![user("u1", "did")])),
        )
        .await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);
        let response = api.as_service().oneshot(request(true)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let calls = policy.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].policy_name, "identity/group/user/list");
        assert_eq!(calls[1].policy_name, "identity/user/show");
        for (call, key) in calls.iter().zip(["group", "user"]) {
            assert_eq!(call.target, serde_json::Value::Null);
            policy_contract::assert_existing_presence(&call.existing, true);
            let existing = call.existing.as_ref().unwrap();
            policy_contract::assert_object_keys(existing, &[key]);
            policy_contract::assert_no_secrets(existing);
        }
    }

    /// Users of domains "d1" and "d2" are members of a group of "d1".
    async fn list_scopeless(target: Option<&str>) -> (StatusCode, Vec<String>) {
        let mut identity_mock = MockIdentityProvider::default();
        identity_mock.expect_get_group().returning(|_, _| {
            Ok(Some(Group {
                id: "g1".into(),
                name: "group".into(),
                domain_id: "d1".into(),
                ..Default::default()
            }))
        });
        identity_mock.expect_list_users().returning(|_, _| {
            Ok(vec![
                UserResponseBuilder::default()
                    .id("u1")
                    .domain_id("d1")
                    .enabled(true)
                    .name("u1")
                    .build()
                    .unwrap(),
                UserResponseBuilder::default()
                    .id("u2")
                    .domain_id("d2")
                    .enabled(true)
                    .name("u2")
                    .build()
                    .unwrap(),
            ])
        });
        let (state, seen) = scopeless_state(
            Provider::mocked_builder().mock_identity(identity_mock),
            MockAssignmentProvider::default(),
            MockResourceProvider::default(),
            8,
            true,
        )
        .await;
        let router = axum::Router::from(openapi_router().with_state(state));
        let response = router
            .oneshot(
                axum::http::Request::builder()
                    .uri("/g1/users")
                    .extension(crate::api::tests::test_fixture_scopeless())
                    .header("OpenStack-Target", target.unwrap_or("system-scope=\"all\""))
                    .body(axum::body::Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let _ = seen;
        let body = http_body_util::BodyExt::collect(response.into_body())
            .await
            .unwrap()
            .to_bytes();
        let listed = serde_json::from_slice::<Value>(&body)
            .ok()
            .and_then(|v| v["users"].as_array().cloned())
            .unwrap_or_default()
            .iter()
            .filter_map(|u| u["id"].as_str().map(String::from))
            .collect();
        (status, listed)
    }

    // Every user is read where it sits: a user of another domain than the
    // requested one is not listed.
    #[tokio::test]
    async fn test_list_keeps_users_of_the_requested_domain() {
        assert_eq!(
            list_scopeless(Some("domain=\"d1\"")).await,
            (StatusCode::OK, vec!["u1".to_string()])
        );
        assert_eq!(
            list_scopeless(Some("domain=\"d2\"")).await.0,
            StatusCode::BAD_REQUEST
        );
    }

    // Members of one domain share the roles read for it: once for the group,
    // once for all of them.
    #[tokio::test]
    async fn test_list_reads_roles_once_per_domain() {
        let (state, seen) = scopeless_state(
            Provider::mocked_builder().mock_identity(identity(
                true,
                vec![user("u1", "did"), user("u2", "did"), user("u3", "did")],
            )),
            MockAssignmentProvider::default(),
            MockResourceProvider::default(),
            2,
            true,
        )
        .await;
        let router = axum::Router::from(openapi_router().with_state(state));
        let status = send(router, "GET", "/g/users", None, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(seen.lock().unwrap().len(), 4);
    }
}
