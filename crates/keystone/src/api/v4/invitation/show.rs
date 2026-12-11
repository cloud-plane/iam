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
//! Invitation: show.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};

use openstack_keystone_api_types::v4::invitation::{Invitation, InvitationResponse};
use openstack_keystone_core::auth::ExecutionContext;

use super::{existing_input, not_found};
use crate::api::auth::Auth;
use crate::api::error::KeystoneApiError;
use crate::keystone::ServiceState;

/// Show an invitation. The token is never returned.
#[utoipa::path(
    get,
    path = "/{invitation_id}",
    operation_id = "/invitation:show",
    params(
        ("domain_id" = String, Path, description = "Target domain id"),
        ("invitation_id" = String, Path, description = "Invitation id"),
    ),
    responses(
        (status = OK, description = "Invitation", body = InvitationResponse),
        (status = NOT_FOUND, description = "No such invitation"),
    ),
    security(("x-auth" = [])),
    tag="invitation"
)]
#[tracing::instrument(
    name = "api::v4::invitation::show",
    level = "debug",
    skip(state, user_auth),
    err(Debug)
)]
pub(super) async fn show(
    Auth(user_auth): Auth,
    Path((domain_id, invitation_id)): Path<(String, String)>,
    State(state): State<ServiceState>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    let found = state
        .provider
        .get_invitation_provider()
        .get_invitation(
            &ExecutionContext::from_auth(&state, &user_auth),
            &domain_id,
            &invitation_id,
        )
        .await?;

    state
        .policy_enforcer
        .enforce(
            "identity/invitation/show",
            &user_auth,
            serde_json::json!({"invitation": null}),
            Some(existing_input(&domain_id, &invitation_id, found.as_ref())),
        )
        .await?;

    let invitation = found.ok_or_else(|| not_found(&invitation_id))?;
    Ok((
        StatusCode::OK,
        Json(InvitationResponse {
            invitation: Invitation::from(invitation),
        }),
    )
        .into_response())
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Method, Request, StatusCode},
    };
    use tower::ServiceExt;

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

    fn mock(found: bool) -> MockInvitationProvider {
        let mut mock = MockInvitationProvider::default();
        mock.expect_get_invitation()
            .returning(move |_, _, id| Ok(found.then(|| invitation(id))));
        mock
    }

    #[tokio::test]
    async fn test_show() {
        let (state, policy) =
            get_capturing_state(Provider::mocked_builder().mock_invitation(mock(true))).await;
        let response = call(
            state,
            get("/i1")
                .extension(test_fixture_scoped())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let calls = policy.calls();
        assert_eq!(calls[0].policy_name, "identity/invitation/show");
        crate::api::tests::policy_contract::assert_existing_presence(&calls[0].existing, true);
        let existing = calls[0].existing.as_ref().unwrap();
        crate::api::tests::policy_contract::assert_no_secrets(existing);
        // No hash of the address or of the token in policy input.
        assert!(!existing.to_string().contains("deadbeef"));
    }

    #[tokio::test]
    async fn test_show_not_found_is_decided_by_policy_first() {
        let (state, policy) =
            get_capturing_state(Provider::mocked_builder().mock_invitation(mock(false))).await;
        let response = call(
            state,
            get("/nope")
                .extension(test_fixture_scoped())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NOT_FOUND);
        assert_eq!(policy.calls().len(), 1);

        let denied = get_mocked_state(
            Provider::mocked_builder().mock_invitation(mock(false)),
            false,
            None,
        )
        .await;
        let response = call(
            denied,
            get("/nope")
                .extension(test_fixture_scoped())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_show_unauthorized() {
        let state = get_mocked_state(
            Provider::mocked_builder().mock_invitation(mock(true)),
            true,
            None,
        )
        .await;
        let response = call(state, get("/i1").body(Body::empty()).unwrap()).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}
