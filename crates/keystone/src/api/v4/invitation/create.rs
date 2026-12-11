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
//! Invitation: create.

use axum::{
    Json,
    extract::{Path, State},
    http::StatusCode,
    response::IntoResponse,
};
use validator::Validate;

use openstack_keystone_api_types::v4::invitation::{
    Invitation, InvitationCreateRequest, InvitationCreatedResponse,
};
use openstack_keystone_core::auth::ExecutionContext;
use openstack_keystone_core::policy::policy_object;

use crate::api::auth::Auth;
use crate::api::error::KeystoneApiError;
use crate::keystone::ServiceState;

/// Invite a person into a domain.
///
/// The caller must be a manager or admin of the domain and authenticated by an
/// interactive login. The token in the response is shown once and is not
/// retrievable again.
#[utoipa::path(
    post,
    path = "/",
    operation_id = "/invitation:create",
    params(("domain_id" = String, Path, description = "Target domain id")),
    request_body = InvitationCreateRequest,
    responses(
        (status = CREATED, description = "Invitation and its token", body = InvitationCreatedResponse),
        (status = BAD_REQUEST, description = "The grants or the invitee are not usable"),
        (status = FORBIDDEN, description = "The caller may not invite into the domain"),
    ),
    security(("x-auth" = [])),
    tag="invitation"
)]
#[tracing::instrument(
    name = "api::v4::invitation::create",
    level = "debug",
    skip(state, user_auth, req),
    err(Debug)
)]
pub(super) async fn create(
    Auth(user_auth): Auth,
    Path(domain_id): Path<String>,
    State(state): State<ServiceState>,
    Json(req): Json<InvitationCreateRequest>,
) -> Result<impl IntoResponse, KeystoneApiError> {
    req.validate()?;

    // Policy sees what is offered, never the invitee's address.
    let invitee_type = match &req.invitation.invitee {
        openstack_keystone_api_types::v4::invitation::InviteeCreate::Email { .. } => "email",
        openstack_keystone_api_types::v4::invitation::InviteeCreate::LinkOnly => "link_only",
        openstack_keystone_api_types::v4::invitation::InviteeCreate::User { .. } => "user",
    };
    state
        .policy_enforcer
        .enforce_serialized(
            "identity/invitation/create",
            &user_auth,
            &policy_object!({"invitation": {
                "domain_id": domain_id,
                "invitee_type": invitee_type,
                "grants": req.invitation.grants,
            }}),
            None,
        )
        .await?;

    let created = state
        .provider
        .get_invitation_provider()
        .create_invitation(
            &ExecutionContext::from_auth(&state, &user_auth),
            req.invitation.into_core(&domain_id),
        )
        .await?;

    Ok((
        StatusCode::CREATED,
        Json(InvitationCreatedResponse {
            invitation: Invitation::from(created.invitation),
            token: created.token,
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
    use tower_http::trace::TraceLayer;

    use openstack_keystone_api_types::v4::invitation::InvitationCreatedResponse;
    use openstack_keystone_core_types::invitation::{InvitationCreated, InvitationProviderError};

    use super::super::openapi_router;
    use super::super::tests::invitation;
    use crate::api::tests::{get_capturing_state, get_mocked_state, test_fixture_scoped};
    use crate::invitation::MockInvitationProvider;
    use crate::provider::Provider;

    const BODY: &str = r#"{"invitation": {"invitee": {"type": "email", "email": "a@example.com"},
        "grants": [{"type": "domain", "role_ids": ["member"]}]}}"#;

    fn post() -> axum::http::request::Builder {
        Request::builder()
            .method(Method::POST)
            .uri("/")
            .header(header::CONTENT_TYPE, "application/json")
    }

    async fn call(
        state: crate::keystone::ServiceState,
        req: Request<Body>,
    ) -> axum::response::Response {
        // The router is mounted under `/domains/{domain_id}/invitations`.
        axum::Router::new()
            .nest(
                "/domains/{domain_id}/invitations",
                openapi_router().split_for_parts().0,
            )
            .layer(TraceLayer::new_for_http())
            .with_state(state)
            .oneshot(req)
            .await
            .unwrap()
    }

    fn at(uri: &str) -> axum::http::request::Builder {
        post().uri(format!("/domains/d1/invitations{uri}"))
    }

    #[tokio::test]
    async fn test_create() {
        let mut mock = MockInvitationProvider::default();
        mock.expect_create_invitation()
            .withf(|_, data| data.domain_id == "d1" && data.grants.len() == 1)
            .returning(|_, _| {
                Ok(InvitationCreated {
                    invitation: invitation("i1"),
                    token: "tok".into(),
                })
            });
        let (state, policy) =
            get_capturing_state(Provider::mocked_builder().mock_invitation(mock)).await;

        let response = call(
            state,
            at("")
                .extension(test_fixture_scoped())
                .body(Body::from(BODY))
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::CREATED);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let res: InvitationCreatedResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!(res.invitation.id, "i1");
        assert_eq!(res.token, "tok");
        // The response never carries the address or its hash.
        let text = String::from_utf8_lossy(&body);
        assert!(!text.contains("deadbeef") && !text.contains("example.com"));

        let calls = policy.calls();
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].policy_name, "identity/invitation/create");
        assert_eq!(calls[0].target["invitation"]["domain_id"], "d1");
        assert_eq!(calls[0].target["invitation"]["invitee_type"], "email");
        assert!(calls[0].existing.is_none());
        crate::api::tests::policy_contract::assert_object_keys(&calls[0].target, &["invitation"]);
        crate::api::tests::policy_contract::assert_no_secrets(&calls[0].target);
        // The address does not reach policy input.
        assert!(!calls[0].target.to_string().contains("example.com"));
    }

    #[tokio::test]
    async fn test_create_policy_denied() {
        let state = get_mocked_state(
            Provider::mocked_builder().mock_invitation(MockInvitationProvider::default()),
            false,
            None,
        )
        .await;
        let response = call(
            state,
            at("")
                .extension(test_fixture_scoped())
                .body(Body::from(BODY))
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }

    #[tokio::test]
    async fn test_create_unauthorized() {
        let state = get_mocked_state(
            Provider::mocked_builder().mock_invitation(MockInvitationProvider::default()),
            true,
            None,
        )
        .await;
        let response = call(state, at("").body(Body::from(BODY)).unwrap()).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn test_create_invalid_body_and_provider_errors() {
        let mut mock = MockInvitationProvider::default();
        mock.expect_create_invitation().returning(|_, _| {
            Err(InvitationProviderError::Forbidden(
                "only a manager or admin of the domain may invite".into(),
            ))
        });
        let state =
            get_mocked_state(Provider::mocked_builder().mock_invitation(mock), true, None).await;
        let empty = r#"{"invitation": {"invitee": {"type": "link_only"}, "grants": []}}"#;
        let response = call(
            state.clone(),
            at("")
                .extension(test_fixture_scoped())
                .body(Body::from(empty))
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let response = call(
            state,
            at("")
                .extension(test_fixture_scoped())
                .body(Body::from(BODY))
                .unwrap(),
        )
        .await;
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
}
