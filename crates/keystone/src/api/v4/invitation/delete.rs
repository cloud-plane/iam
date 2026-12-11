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
//! Invitation: revoke.

use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};

use openstack_keystone_core::auth::ExecutionContext;

use super::{existing_input, not_found};
use crate::api::auth::Auth;
use crate::api::error::KeystoneApiError;
use crate::keystone::ServiceState;

/// Revoke a pending invitation. The record stays visible as `revoked`.
#[utoipa::path(
    delete,
    path = "/{invitation_id}",
    operation_id = "/invitation:delete",
    params(
        ("domain_id" = String, Path, description = "Target domain id"),
        ("invitation_id" = String, Path, description = "Invitation id"),
    ),
    responses(
        (status = NO_CONTENT, description = "Invitation revoked"),
        (status = NOT_FOUND, description = "No such invitation"),
        (status = CONFLICT, description = "The invitation is no longer pending"),
    ),
    security(("x-auth" = [])),
    tag="invitation"
)]
#[tracing::instrument(
    name = "api::v4::invitation::delete",
    level = "debug",
    skip(state, user_auth),
    err(Debug)
)]
pub(super) async fn remove(
    Auth(user_auth): Auth,
    Path((domain_id, invitation_id)): Path<(String, String)>,
    State(state): State<ServiceState>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    let exec = ExecutionContext::from_auth(&state, &user_auth);
    let found = state
        .provider
        .get_invitation_provider()
        .get_invitation(&exec, &domain_id, &invitation_id)
        .await?;

    state
        .policy_enforcer
        .enforce(
            "identity/invitation/delete",
            &user_auth,
            serde_json::json!({"invitation": null}),
            Some(existing_input(&domain_id, &invitation_id, found.as_ref())),
        )
        .await?;

    let invitation = found.ok_or_else(|| not_found(&invitation_id))?;
    state
        .provider
        .get_invitation_provider()
        .revoke_invitation(&exec, &invitation.domain_id, &invitation.id)
        .await?;
    Ok(StatusCode::NO_CONTENT.into_response())
}

#[cfg(test)]
mod tests {
    use axum::{
        body::Body,
        http::{Method, Request, StatusCode},
    };
    use tower::ServiceExt;

    use openstack_keystone_core_types::invitation::{InvitationProviderError, InvitationState};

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

    fn delete(uri: &str) -> axum::http::request::Builder {
        Request::builder()
            .method(Method::DELETE)
            .uri(format!("/domains/d1/invitations{uri}"))
    }

    fn mock(revoke: Option<Result<(), InvitationProviderError>>) -> MockInvitationProvider {
        let mut mock = MockInvitationProvider::default();
        mock.expect_get_invitation()
            .returning(|_, _, id| Ok(Some(invitation(id))));
        if let Some(result) = revoke {
            let mut result = Some(result);
            mock.expect_revoke_invitation().returning(move |_, _, id| {
                result.take().unwrap_or(Ok(())).map(|()| {
                    let mut i = invitation(id);
                    i.state = InvitationState::Revoked;
                    i
                })
            });
        }
        mock
    }

    #[tokio::test]
    async fn test_delete() {
        let (state, policy) =
            get_capturing_state(Provider::mocked_builder().mock_invitation(mock(Some(Ok(())))))
                .await;
        let response = call(
            state,
            delete("/i1")
                .extension(test_fixture_scoped())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::NO_CONTENT);
        let calls = policy.calls();
        assert_eq!(calls[0].policy_name, "identity/invitation/delete");
        crate::api::tests::policy_contract::assert_existing_presence(&calls[0].existing, true);
    }

    #[tokio::test]
    async fn test_delete_not_pending_is_conflict() {
        let state = get_mocked_state(
            Provider::mocked_builder().mock_invitation(mock(Some(Err(
                InvitationProviderError::Conflict(
                    "only a pending invitation can be revoked".into(),
                ),
            )))),
            true,
            None,
        )
        .await;
        let response = call(
            state,
            delete("/i1")
                .extension(test_fixture_scoped())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn test_delete_denied_and_unauthorized() {
        let denied = get_mocked_state(
            Provider::mocked_builder().mock_invitation(mock(None)),
            false,
            None,
        )
        .await;
        let response = call(
            denied,
            delete("/i1")
                .extension(test_fixture_scoped())
                .body(Body::empty())
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
        let anon = get_mocked_state(
            Provider::mocked_builder().mock_invitation(mock(None)),
            true,
            None,
        )
        .await;
        let response = call(anon, delete("/i1").body(Body::empty()).unwrap()).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}
