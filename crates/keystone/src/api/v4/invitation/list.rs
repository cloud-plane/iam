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
//! Invitation: list.

use axum::{
    Json,
    extract::{OriginalUri, Path, Query, State},
    http::StatusCode,
    response::IntoResponse,
};

use openstack_keystone_api_types::PaginationQuery;
use openstack_keystone_api_types::v4::invitation::{
    Invitation, InvitationList, InvitationListParameters,
};
use openstack_keystone_core::auth::ExecutionContext;
use openstack_keystone_core::policy::{PolicyError, policy_object};
use openstack_keystone_core_types::ListPagination;
use openstack_keystone_core_types::invitation as provider_types;

use crate::api::auth::Auth;
use crate::api::common::{ResourceIdentifier, collect_authorized_page, paginate_forward_filtered};
use crate::api::error::KeystoneApiError;
use crate::keystone::ServiceState;

impl ResourceIdentifier for Invitation {
    fn get_id(&self) -> String {
        self.id.clone()
    }
}

/// List the invitations of a domain, in every state.
///
/// Ended invitations stay listed until the retention sweep. Every returned
/// invitation is re-checked against the show policy.
#[utoipa::path(
    get,
    path = "/",
    operation_id = "/invitation:list",
    params(
        ("domain_id" = String, Path, description = "Target domain id"),
        InvitationListParameters,
        PaginationQuery,
    ),
    responses(
        (status = OK, description = "Invitations", body = InvitationList),
    ),
    security(("x-auth" = [])),
    tag="invitation"
)]
#[tracing::instrument(
    name = "api::v4::invitation::list",
    level = "debug",
    skip(state, user_auth),
    err(Debug)
)]
pub(super) async fn list(
    Auth(user_auth): Auth,
    OriginalUri(original_url): OriginalUri,
    Path(domain_id): Path<String>,
    Query(query): Query<InvitationListParameters>,
    Query(pagination): Query<PaginationQuery>,
    State(state): State<ServiceState>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    state
        .policy_enforcer
        .enforce_serialized(
            "identity/invitation/list",
            &user_auth,
            &policy_object!({"invitation": {"domain_id": domain_id, "state": query.state}}),
            None,
        )
        .await?;

    let config = state.config_manager.config.read().await;
    let limit = config.resolve_list_limit(&config.invitations.list_limit, pagination.limit);
    let base_params = provider_types::InvitationListParameters {
        domain_id: Some(domain_id),
        state: query.state.map(Into::into),
        pagination: ListPagination::default(),
    };

    let provider = state.provider.get_invitation_provider();
    let exec_ctx = ExecutionContext::from_auth(&state, &user_auth);
    let exec = &exec_ctx;
    let enforcer = &state.policy_enforcer;
    let auth = &user_auth;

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
                Ok(provider
                    .list_invitations(exec, &params)
                    .await?
                    .into_iter()
                    .map(Invitation::from)
                    .collect())
            }
        },
        |item: Invitation| async move {
            match enforcer
                .enforce_serialized(
                    "identity/invitation/show",
                    auth,
                    &policy_object!({"invitation": null}),
                    Some(&policy_object!({"invitation": item})),
                )
                .await
            {
                Ok(_) => Ok(Some(item)),
                Err(PolicyError::Forbidden(_)) => Ok(None),
                Err(err) => Err(err.into()),
            }
        },
    )
    .await?;

    let (invitations, links) = paginate_forward_filtered(
        &config,
        &config.invitations.list_limit,
        page,
        &pagination,
        &original_url,
    )?;

    Ok((StatusCode::OK, Json(InvitationList { invitations, links })).into_response())
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Method, Request, StatusCode},
    };
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use openstack_keystone_api_types::v4::invitation::InvitationList;

    use super::super::openapi_router;
    use super::super::tests::invitation;
    use crate::api::tests::{get_capturing_state, get_mocked_state, test_fixture_scoped};
    use crate::invitation::MockInvitationProvider;
    use crate::provider::Provider;

    async fn call(
        state: crate::keystone::ServiceState,
        req: Request<Body>,
    ) -> axum::response::Response {
        axum::Router::new()
            .nest(
                "/domains/{domain_id}/invitations",
                openapi_router().split_for_parts().0,
            )
            .with_state(state)
            .oneshot(req)
            .await
            .unwrap()
    }

    fn get(uri: &str) -> axum::http::request::Builder {
        Request::builder()
            .method(Method::GET)
            .uri(format!("/domains/d1/invitations{uri}"))
    }

    fn mock() -> MockInvitationProvider {
        let mut mock = MockInvitationProvider::default();
        mock.expect_list_invitations()
            .withf(|_, p| p.domain_id.as_deref() == Some("d1"))
            .returning(|_, _| Ok(vec![invitation("i1"), invitation("i2")]));
        mock
    }

    #[tokio::test]
    async fn test_list() {
        let (state, policy) =
            get_capturing_state(Provider::mocked_builder().mock_invitation(mock())).await;
        let response = call(
            state,
            get("")
                .extension(test_fixture_scoped())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let res: InvitationList = serde_json::from_slice(&body).unwrap();
        assert_eq!(res.invitations.len(), 2);
        let calls = policy.calls();
        assert_eq!(calls[0].policy_name, "identity/invitation/list");
        assert_eq!(calls[0].target["invitation"]["domain_id"], "d1");
        crate::api::tests::policy_contract::assert_object_keys(&calls[0].target, &["invitation"]);
        crate::api::tests::policy_contract::assert_no_secrets(&calls[0].target);
        crate::api::tests::policy_contract::assert_existing_presence(&calls[0].existing, false);
        // Each item is re-checked individually with the show policy.
        let shows = calls
            .iter()
            .filter(|c| c.policy_name == "identity/invitation/show")
            .count();
        assert_eq!(shows, 2);
        for show in calls
            .iter()
            .filter(|c| c.policy_name == "identity/invitation/show")
        {
            crate::api::tests::policy_contract::assert_existing_presence(&show.existing, true);
            if let Some(existing) = &show.existing {
                crate::api::tests::policy_contract::assert_no_secrets(existing);
            }
        }
    }

    #[tokio::test]
    async fn test_list_denied_and_unauthorized() {
        let denied = get_mocked_state(
            Provider::mocked_builder().mock_invitation(mock()),
            false,
            None,
        )
        .await;
        let response = call(
            denied,
            get("")
                .extension(test_fixture_scoped())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let anon = get_mocked_state(
            Provider::mocked_builder().mock_invitation(mock()),
            true,
            None,
        )
        .await;
        let response = call(anon, get("").body(Body::empty()).unwrap()).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}
