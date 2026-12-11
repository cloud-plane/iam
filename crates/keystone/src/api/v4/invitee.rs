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
//! Invitation API for the invitee (ADR 0046 §2, §3a, §4).
//!
//! Mounted at `/v4/invitations`: the caller's own invitations, and accepting
//! or declining one with its token.
//!
//! OPA input structure: `input.target.invitation` is always null for accept
//! and decline (the token never reaches policy input), and
//! `input.existing.invitation` carries the listed item for the per-item
//! re-check of the list.

use axum::{Json, extract::State, http::StatusCode, response::IntoResponse};
use utoipa::OpenApi;
use utoipa_axum::{router::OpenApiRouter, routes};
use validator::Validate;

use openstack_keystone_api_types::v4::invitation::{
    Invitation, InvitationAnswerRequest, InvitationList, InvitationResponse,
};
use openstack_keystone_core::auth::ExecutionContext;
use openstack_keystone_core::policy::{PolicyError, policy_object};

use crate::api::auth::Auth;
use crate::api::error::KeystoneApiError;
use crate::keystone::ServiceState;

/// OpenApi specification for the invitee side of the invitation API.
#[derive(OpenApi)]
#[openapi(
    tags(
        (name="invitation_invitee", description=r#"Answering domain member invitations (ADR 0046).

The caller lists the invitations addressed to them, and accepts or declines one
with its token. Accepting requires a fresh interactive login."#),
    )
)]
pub struct ApiDoc;

pub(super) fn openapi_router() -> OpenApiRouter<ServiceState> {
    OpenApiRouter::new()
        .routes(routes!(list))
        .routes(routes!(accept))
        .routes(routes!(decline))
}

/// List the invitations addressed to the caller.
///
/// Only invitations naming the caller as the invitee are returned, in every
/// state; there is no lookup by address or id. The token is never returned.
#[utoipa::path(
    get,
    path = "/",
    operation_id = "/invitation_invitee:list",
    responses((status = OK, description = "Invitations", body = InvitationList)),
    security(("x-auth" = [])),
    tag="invitation_invitee"
)]
#[tracing::instrument(
    name = "api::v4::invitee::list",
    level = "debug",
    skip(state, user_auth),
    err(Debug)
)]
async fn list(
    Auth(user_auth): Auth,
    State(state): State<ServiceState>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    state
        .policy_enforcer
        .enforce_serialized(
            "identity/invitation/list_own",
            &user_auth,
            &policy_object!({"invitation": null}),
            None,
        )
        .await?;

    let found = state
        .provider
        .get_invitation_provider()
        .list_invitations_for_invitee(&ExecutionContext::from_auth(&state, &user_auth))
        .await?;

    // Every item is re-checked on its own.
    let mut invitations = Vec::new();
    for item in found.into_iter().map(Invitation::from) {
        match state
            .policy_enforcer
            .enforce_serialized(
                "identity/invitation/show_own",
                &user_auth,
                &policy_object!({"invitation": null}),
                Some(&policy_object!({"invitation": item})),
            )
            .await
        {
            Ok(_) => invitations.push(item),
            Err(PolicyError::Forbidden(_)) => {}
            Err(err) => return Err(err.into()),
        }
    }
    Ok((
        StatusCode::OK,
        Json(InvitationList {
            invitations,
            links: None,
        }),
    )
        .into_response())
}

/// Accept an invitation.
///
/// The caller must have logged in interactively within the invitation's
/// `max_auth_age_secs` and must match the invitee constraint. The offered
/// assignments are granted to the caller's own user.
#[utoipa::path(
    post,
    path = "/accept",
    operation_id = "/invitation_invitee:accept",
    request_body = InvitationAnswerRequest,
    responses(
        (status = OK, description = "Accepted invitation", body = InvitationResponse),
        (status = FORBIDDEN, description = "The login or the user does not qualify"),
        (status = NOT_FOUND, description = "No invitation for this token"),
        (status = CONFLICT, description = "The invitation can no longer be accepted"),
    ),
    security(("x-auth" = [])),
    tag="invitation_invitee"
)]
#[tracing::instrument(
    name = "api::v4::invitee::accept",
    level = "debug",
    skip(state, user_auth, req),
    err(Debug)
)]
async fn accept(
    Auth(user_auth): Auth,
    State(state): State<ServiceState>,
    Json(req): Json<InvitationAnswerRequest>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    req.validate()?;
    state
        .policy_enforcer
        .enforce_serialized(
            "identity/invitation/accept",
            &user_auth,
            &policy_object!({"invitation": null}),
            None,
        )
        .await?;
    let invitation = state
        .provider
        .get_invitation_provider()
        .accept_invitation(
            &ExecutionContext::from_auth(&state, &user_auth),
            &req.invitation.token,
        )
        .await?;
    Ok((
        StatusCode::OK,
        Json(InvitationResponse {
            invitation: Invitation::from(invitation),
        }),
    )
        .into_response())
}

/// Decline an invitation. Only the named invitee may; a link-only invitation
/// cannot be declined and ends by expiry or revocation.
#[utoipa::path(
    post,
    path = "/decline",
    operation_id = "/invitation_invitee:decline",
    request_body = InvitationAnswerRequest,
    responses(
        (status = OK, description = "Declined invitation", body = InvitationResponse),
        (status = FORBIDDEN, description = "The caller is not the named invitee"),
        (status = NOT_FOUND, description = "No invitation for this token"),
        (status = CONFLICT, description = "The invitation is no longer pending"),
    ),
    security(("x-auth" = [])),
    tag="invitation_invitee"
)]
#[tracing::instrument(
    name = "api::v4::invitee::decline",
    level = "debug",
    skip(state, user_auth, req),
    err(Debug)
)]
async fn decline(
    Auth(user_auth): Auth,
    State(state): State<ServiceState>,
    Json(req): Json<InvitationAnswerRequest>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    req.validate()?;
    state
        .policy_enforcer
        .enforce_serialized(
            "identity/invitation/decline",
            &user_auth,
            &policy_object!({"invitation": null}),
            None,
        )
        .await?;
    let invitation = state
        .provider
        .get_invitation_provider()
        .decline_invitation(
            &ExecutionContext::from_auth(&state, &user_auth),
            &req.invitation.token,
        )
        .await?;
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
        http::{Method, Request, StatusCode, header},
    };
    use http_body_util::BodyExt;
    use tower::ServiceExt;

    use openstack_keystone_api_types::v4::invitation::{InvitationList, InvitationResponse};
    use openstack_keystone_core_types::invitation::{InvitationProviderError, InvitationState};

    use super::super::invitation::tests::invitation;
    use super::openapi_router;
    use crate::api::tests::{get_capturing_state, get_mocked_state, test_fixture_scoped};
    use crate::invitation::MockInvitationProvider;
    use crate::provider::Provider;

    const BODY: &str = r#"{"invitation": {"token": "secret-token"}}"#;

    async fn call(
        state: crate::keystone::ServiceState,
        req: Request<Body>,
    ) -> axum::response::Response {
        axum::Router::new()
            .nest("/invitations", openapi_router().split_for_parts().0)
            .with_state(state)
            .oneshot(req)
            .await
            .unwrap()
    }

    fn post(uri: &str) -> axum::http::request::Builder {
        Request::builder()
            .method(Method::POST)
            .uri(format!("/invitations{uri}"))
            .header(header::CONTENT_TYPE, "application/json")
    }

    #[tokio::test]
    async fn test_accept() {
        let mut mock = MockInvitationProvider::default();
        mock.expect_accept_invitation()
            .withf(|_, token| token == "secret-token")
            .returning(|_, _| {
                let mut i = invitation("i1");
                i.state = InvitationState::Accepted;
                Ok(i)
            });
        let (state, policy) =
            get_capturing_state(Provider::mocked_builder().mock_invitation(mock)).await;
        let response = call(
            state,
            post("/accept")
                .extension(test_fixture_scoped())
                .body(Body::from(BODY))
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let res: InvitationResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(res.invitation.id, "i1");
        let calls = policy.calls();
        assert_eq!(calls[0].policy_name, "identity/invitation/accept");
        // The token never reaches policy input.
        assert!(!calls[0].target.to_string().contains("secret-token"));
        crate::api::tests::policy_contract::assert_no_secrets(&calls[0].target);
    }

    #[tokio::test]
    async fn test_accept_and_decline_errors() {
        for (path, err, status) in [
            (
                "/accept",
                InvitationProviderError::Forbidden("stale login".into()),
                StatusCode::FORBIDDEN,
            ),
            (
                "/accept",
                InvitationProviderError::Conflict("ended".into()),
                StatusCode::CONFLICT,
            ),
            (
                "/decline",
                InvitationProviderError::NotFound("invitation".into()),
                StatusCode::NOT_FOUND,
            ),
        ] {
            let mut mock = MockInvitationProvider::default();
            let mut err = Some(err);
            mock.expect_accept_invitation()
                .returning(move |_, _| Err(err.take().unwrap()));
            let mut err2 = Some(InvitationProviderError::NotFound("invitation".into()));
            mock.expect_decline_invitation()
                .returning(move |_, _| Err(err2.take().unwrap()));
            let state =
                get_mocked_state(Provider::mocked_builder().mock_invitation(mock), true, None)
                    .await;
            let response = call(
                state,
                post(path)
                    .extension(test_fixture_scoped())
                    .body(Body::from(BODY))
                    .unwrap(),
            )
            .await;
            assert_eq!(response.status(), status, "{path}");
        }
    }

    #[tokio::test]
    async fn test_accept_decline_denied_unauthorized_and_invalid() {
        for path in ["/accept", "/decline"] {
            let denied = get_mocked_state(
                Provider::mocked_builder().mock_invitation(MockInvitationProvider::default()),
                false,
                None,
            )
            .await;
            let response = call(
                denied,
                post(path)
                    .extension(test_fixture_scoped())
                    .body(Body::from(BODY))
                    .unwrap(),
            )
            .await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);

            let state = get_mocked_state(
                Provider::mocked_builder().mock_invitation(MockInvitationProvider::default()),
                true,
                None,
            )
            .await;
            let response = call(state.clone(), post(path).body(Body::from(BODY)).unwrap()).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            let response = call(
                state,
                post(path)
                    .extension(test_fixture_scoped())
                    .body(Body::from(r#"{"invitation": {"token": ""}}"#))
                    .unwrap(),
            )
            .await;
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn test_list_rechecks_every_item() {
        let mut mock = MockInvitationProvider::default();
        mock.expect_list_invitations_for_invitee()
            .returning(|_| Ok(vec![invitation("i1"), invitation("i2")]));
        let (state, policy) =
            get_capturing_state(Provider::mocked_builder().mock_invitation(mock)).await;
        let response = call(
            state,
            Request::builder()
                .method(Method::GET)
                .uri("/invitations")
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
        assert_eq!(calls[0].policy_name, "identity/invitation/list_own");
        let shows = calls
            .iter()
            .filter(|c| c.policy_name == "identity/invitation/show_own")
            .count();
        assert_eq!(shows, 2);
    }
}
