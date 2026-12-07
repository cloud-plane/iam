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
//! Service grant redemption grant
//! (`urn:openstack:params:oauth:grant-type:service-grant`, ADR 0036 §5).

use axum::{
    Json,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use cadf::{Initiator, Outcome, OutcomeReason};
use governor::clock::Clock as _;

use openstack_keystone_config::Interface;
use openstack_keystone_core::common::SpiffeId;
use openstack_keystone_core::oauth2_client::jwt_svid_auth::{
    CLIENT_ASSERTION_TYPE_JWT_BEARER, JwtSvidAuthError,
};
use openstack_keystone_core::service_grant::redeem::{
    ClientAuthentication, ServiceGrantRedeemError, build_service_grant_claims,
    redeem_service_grant_as,
};

use crate::audit::{
    Oauth2Grant, build_initiator_from_vsc, build_initiator_unknown, emit_oauth2_grant_event,
    emit_service_grant_event,
};
use crate::keystone::ServiceState;

use super::common::{rate_limit_key, sign_jwt};
use super::token_exchange::requested_audience;
use super::{Oauth2TokenError, TokenForm, TokenResponse};
use crate::api::v4::oauth2::well_known::base_url;

/// The service grant redemption grant type (ADR 0036 §5.1).
pub(super) const SERVICE_GRANT_GRANT_TYPE: &str =
    "urn:openstack:params:oauth:grant-type:service-grant";

/// Redeem a service grant for a short-lived access token acting for the
/// grantor (ADR 0036 §5).
///
/// The grantee authenticates one of two ways, and never both:
///
/// - `tls_client_auth`: the X.509-SVID of the TLS connection on the internal
///   interface must match the grantee client's `spiffe_ids`.
/// - `private_key_jwt` (ADR 0036 §5.1): on the public interface, a SPIRE
///   JWT-SVID as the `client_assertion`, verified against the trust domain's
///   bundle, recorded against replay, and matched with `spiffe_ids` exactly like
///   an X.509-SVID.
///
/// No client secret exists, and no refresh token is issued; the service
/// redeems the grant again when the token nears expiry, which re-runs every
/// check.
#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_service_grant_grant(
    state: &ServiceState,
    domain_id: &str,
    headers: &HeaderMap,
    form: &TokenForm,
    oauth2_cfg: &openstack_keystone_config::Oauth2Provider,
    correlation_id: &str,
    interface: Interface,
    svid: Option<&SpiffeId>,
    peer_addr: Option<std::net::SocketAddr>,
) -> Result<Response, Oauth2TokenError> {
    let mut refusal = Refusal::default();
    let result = redeem(
        state,
        domain_id,
        headers,
        form,
        oauth2_cfg,
        correlation_id,
        interface,
        svid,
        peer_addr,
        &mut refusal,
    )
    .await;
    // A refusal is audited (ADR 0036 §8) so a replayed or probing caller
    // leaves a record. A rate limited request is not: the limiter exists to
    // keep a flood from costing anything.
    if let Err(e) = &result
        && e.status() != StatusCode::TOO_MANY_REQUESTS
    {
        let reason = Some(OutcomeReason::literal(
            refusal.reason.unwrap_or_else(|| e.error_code()),
        ));
        let initiator = refusal.initiator.unwrap_or_else(build_initiator_unknown);
        // Only a resolved client is recorded: the `client_id` of the form is
        // the caller's claim and not evidence of anything.
        let client_id = refusal.client_id.as_deref().unwrap_or("unknown");
        let grant = Oauth2Grant {
            client_id,
            grant_type: "service_grant",
        };
        match refusal.service_grant {
            Some(service_grant) => emit_service_grant_event(
                &state.audit_dispatcher,
                correlation_id,
                "authenticate",
                initiator,
                grant,
                service_grant,
                Outcome::Failure,
                reason,
            ),
            None => emit_oauth2_grant_event(
                &state.audit_dispatcher,
                correlation_id,
                "authenticate",
                initiator,
                grant,
                Outcome::Failure,
                reason,
            ),
        }
    }
    result
}

/// What a refused redemption knows about the request, for its audit event.
/// Filled in as far as the request got: nothing before the client is
/// authenticated, the authenticated identity afterwards, the resolved grant
/// and client once redeemed.
#[derive(Default)]
struct Refusal {
    /// Audit reason overriding the token error code.
    reason: Option<&'static str>,
    /// Initiator, once the grantor is known.
    initiator: Option<Initiator>,
    /// Resolved client, once the redemption went through.
    client_id: Option<String>,
    /// Service grant attachment, once the client is authenticated.
    service_grant: Option<cadf::ServiceGrantAudit>,
}

#[allow(clippy::too_many_arguments)]
async fn redeem(
    state: &ServiceState,
    domain_id: &str,
    headers: &HeaderMap,
    form: &TokenForm,
    oauth2_cfg: &openstack_keystone_config::Oauth2Provider,
    correlation_id: &str,
    interface: Interface,
    svid: Option<&SpiffeId>,
    peer_addr: Option<std::net::SocketAddr>,
    refusal: &mut Refusal,
) -> Result<Response, Oauth2TokenError> {
    let assertion = form.client_assertion.as_deref().filter(|a| !a.is_empty());
    // Pre-verification limit (ADR 0026 §7.A), keyed on the peer and checked
    // before any bundle lookup, signature check or refusal on the public
    // interface: the caller is not authenticated yet, and every refusal is
    // audited. The internal interface is limited the same way when the peer
    // address is known; without one all callers would share a single bucket.
    if interface == Interface::Public || peer_addr.is_some() {
        let peer = peer_addr.map_or_else(|| "unknown".to_string(), |a| a.ip().to_string());
        if let Err(not_until) = state
            .oauth2_token_rate_limiter
            .check_key(&rate_limit_key("service_grant_assertion", &peer))
        {
            let retry_after = not_until
                .wait_time_from(state.oauth2_token_rate_limiter.clock().now())
                .as_secs()
                .max(1);
            return Err(Oauth2TokenError::too_many_requests(retry_after));
        }
    }
    let verified;
    let runtime;
    let auth = match (svid, interface, assertion) {
        // The X.509-SVID of the internal interface; an assertion next to it
        // is a confused request, never a second chance.
        (Some(svid), Interface::Internal, None) => ClientAuthentication::X509Svid(svid),
        (_, Interface::Public, Some(assertion)) => {
            if form.client_secret.is_some()
                || form.client_assertion_type.as_deref() != Some(CLIENT_ASSERTION_TYPE_JWT_BEARER)
            {
                return Err(Oauth2TokenError::invalid_client(
                    "client authentication failed",
                ));
            }
            runtime = state.jwt_svid_runtime().await.ok_or_else(|| {
                refusal.reason = Some("AssertionCheckUnavailable");
                Oauth2TokenError::invalid_client("client authentication failed")
            })?;
            verified = runtime.verify(assertion).await.map_err(|e| match e {
                JwtSvidAuthError::Unavailable(why) => {
                    tracing::warn!(reason = %why, "client assertion check unavailable");
                    refusal.reason = Some("AssertionCheckUnavailable");
                    Oauth2TokenError::assertion_check_unavailable(5)
                }
                other => {
                    refusal.reason = Some("AssertionInvalid");
                    tracing::info!(error = %other, "client assertion refused");
                    Oauth2TokenError::invalid_client("client authentication failed")
                }
            })?;
            ClientAuthentication::JwtSvid {
                verified: &verified,
                runtime: &runtime,
            }
        }
        _ => {
            return Err(Oauth2TokenError::invalid_client(
                "service grants are redeemed with an X.509-SVID on the internal interface \
                 or a JWT-SVID client assertion on the public interface",
            ));
        }
    };
    let svid = auth.svid();
    // Step 1 (ADR 0026 §7.A): rate limit before any lookup, keyed on the
    // presented identity.
    if let Err(not_until) = state
        .oauth2_token_rate_limiter
        .check_key(&rate_limit_key("service_grant", &svid.to_string()))
    {
        let retry_after = not_until
            .wait_time_from(state.oauth2_token_rate_limiter.clock().now())
            .as_secs()
            .max(1);
        return Err(Oauth2TokenError::too_many_requests(retry_after));
    }
    let Some(grant_id) = form.grant_id.as_deref().filter(|g| !g.is_empty()) else {
        return Err(Oauth2TokenError::invalid_request(
            "missing required parameter: grant_id",
        ));
    };
    refusal.service_grant = Some(
        cadf::ServiceGrantAudit::new(grant_id, "unknown", "unknown", svid.as_str(), "unknown")
            .with_auth_method(auth.method()),
    );
    let roles = form
        .roles
        .as_deref()
        .map(|roles| roles.split_whitespace().map(str::to_string).collect());

    let redeemed = redeem_service_grant_as(
        state,
        domain_id,
        &auth,
        form.client_id.as_deref(),
        grant_id,
        roles,
    )
    .await
    .map_err(|e| {
        tracing::info!(grant_id, error = %e, "service grant redemption refused");
        refusal.reason = match &e {
            ServiceGrantRedeemError::AssertionReplayed => Some("AssertionReplay"),
            ServiceGrantRedeemError::AssertionCheckUnavailable(_) => {
                Some("AssertionCheckUnavailable")
            }
            _ => None,
        };
        redeem_error(e)
    })?;
    // From here the grant and client are resolved: a refusal records them.
    refusal.client_id = Some(redeemed.client.client_id.clone());
    refusal.initiator = Some(build_initiator_from_vsc(&redeemed.vsc));
    refusal.service_grant = Some(
        cadf::ServiceGrantAudit::new(
            &redeemed.grant.id,
            &redeemed.grant.grantor_user_id,
            &redeemed.client.client_id,
            svid.as_str(),
            redeemed.grant.target.project_id(),
        )
        .with_auth_method(auth.method()),
    );

    // `scope` keeps its ADR 0026 §4 meaning and has no effect on roles.
    let scope = match form.scope.as_deref() {
        Some(scope) => {
            if scope
                .split_whitespace()
                .any(|s| !redeemed.client.allowed_scopes.iter().any(|a| a == s))
            {
                return Err(Oauth2TokenError::invalid_scope(
                    "requested scope exceeds the client's allowed_scopes",
                ));
            }
            scope.to_string()
        }
        None => "openstack:api".to_string(),
    };
    let audience = requested_audience(state, &form.audience).await?;

    let base = base_url(state, headers).await;
    let issuer = format!("{base}/v4/oauth2/{domain_id}");
    let now = chrono::Utc::now().timestamp();
    // The token never outlives the grant: its expiry or the client's
    // current maximum grant lifetime, whichever comes first.
    let mut access_lifetime = i64::from(oauth2_cfg.access_token_lifetime_minutes) * 60;
    if let Some(valid_until) = redeemed.valid_until {
        access_lifetime = access_lifetime.min(valid_until.timestamp() - now);
    }
    if access_lifetime <= 0 {
        return Err(Oauth2TokenError::grant_disabled());
    }
    let claims = build_service_grant_claims(
        &redeemed,
        domain_id,
        &issuer,
        uuid::Uuid::new_v4().to_string(),
        now,
        now + access_lifetime,
        audience,
    )
    .map_err(redeem_error)?;
    let access_token = sign_jwt(state, domain_id, &claims).await?;

    emit_service_grant_event(
        &state.audit_dispatcher,
        correlation_id,
        "authenticate",
        build_initiator_from_vsc(&redeemed.vsc),
        Oauth2Grant {
            client_id: &redeemed.client.client_id,
            grant_type: "service_grant",
        },
        cadf::ServiceGrantAudit::new(
            &redeemed.grant.id,
            &redeemed.grant.grantor_user_id,
            &redeemed.client.client_id,
            svid.as_str(),
            redeemed.grant.target.project_id(),
        )
        .with_auth_method(auth.method()),
        Outcome::Success,
        None,
    );

    let response = TokenResponse {
        issued_token_type: None,
        access_token,
        token_type: "Bearer",
        expires_in: access_lifetime,
        scope,
        id_token: None,
        refresh_token: None,
    };
    Ok((StatusCode::OK, Json(response)).into_response())
}

/// Map a refused redemption to its token endpoint error.
fn redeem_error(e: ServiceGrantRedeemError) -> Oauth2TokenError {
    match e {
        ServiceGrantRedeemError::UnknownGrant | ServiceGrantRedeemError::Authentication(_) => {
            Oauth2TokenError::invalid_grant("the service grant is unknown or not redeemable here")
        }
        ServiceGrantRedeemError::InvalidClient | ServiceGrantRedeemError::AssertionReplayed => {
            Oauth2TokenError::invalid_client("client authentication failed")
        }
        ServiceGrantRedeemError::AssertionCheckUnavailable(reason) => {
            tracing::warn!(%reason, "client assertion replay check unavailable");
            Oauth2TokenError::assertion_check_unavailable(5)
        }
        ServiceGrantRedeemError::Disabled(_) | ServiceGrantRedeemError::RoleLost => {
            Oauth2TokenError::grant_disabled()
        }
        ServiceGrantRedeemError::InvalidRoles => Oauth2TokenError::invalid_request(
            "roles must be a non-empty subset of the grant's roles",
        ),
        ServiceGrantRedeemError::Provider(_) => Oauth2TokenError::internal("token issuance failed"),
    }
}

#[cfg(test)]
mod tests {
    use axum::http::StatusCode;
    use chrono::Utc;
    use tower::ServiceExt;
    use tower_http::trace::TraceLayer;

    use openstack_keystone_config::Interface;
    use openstack_keystone_core::common::SpiffeId;
    use openstack_keystone_core_types::assignment::{Assignment, AssignmentType};
    use openstack_keystone_core_types::oauth2_client::{DelegationPolicy, OAuth2ClientResource};
    use openstack_keystone_core_types::resource::ProjectRef;
    use openstack_keystone_core_types::service_grant::*;

    use crate::api::tests::get_mocked_state;
    use crate::api::v4::oauth2::openapi_router;
    use crate::api::v4::oauth2::token::test_fixtures::{
        confidential_client, json_body, jwt_claims, ok_key_mock, refresh_identity_mock,
        refresh_user, request,
    };
    use crate::assignment::MockAssignmentProvider;
    use crate::oauth2_client::MockOauth2ClientProvider;
    use crate::provider::Provider;
    use crate::resource::MockResourceProvider;
    use crate::role::MockRoleProvider;
    use crate::service_grant::MockServiceGrantProvider;

    const SVID: &str = "spiffe://td/service/heat-engine/host/h1";
    const BODY: &str =
        "grant_type=urn%3Aopenstack%3Aparams%3Aoauth%3Agrant-type%3Aservice-grant&grant_id=g1";

    fn grant(enabled: bool) -> ServiceGrant {
        ServiceGrant {
            id: "g1".into(),
            version: 1,
            domain_id: "domain-1".into(),
            grantor_user_id: "user-1".into(),
            grantee: Grantee::Client {
                client_id: "client-1".into(),
                client_domain_id: "domain-1".into(),
            },
            target: GrantTarget::Project {
                project_id: "project-1".into(),
                project_domain_id: "domain-1".into(),
            },
            role_ids: vec!["member".into()],
            expires_at: None,
            description: None,
            enabled,
            created_at: Utc::now(),
            last_redeemed_at: Some(Utc::now()),
            disabled_reason: None,
        }
    }

    async fn service_client(method: &str) -> OAuth2ClientResource {
        OAuth2ClientResource {
            client_secret_hash: None,
            token_endpoint_auth_method: method.into(),
            grant_types: vec![],
            spiffe_ids: vec!["spiffe://td/service/heat-engine/host/*".into()],
            delegation: Some(DelegationPolicy {
                service_grants: true,
                ..Default::default()
            }),
            ..confidential_client().await
        }
    }

    /// Mocks for a redemption of `stored` where the grantor holds `roles`.
    async fn provider(
        stored: Option<ServiceGrant>,
        roles: &'static [&'static str],
    ) -> crate::provider::ProviderBuilder {
        provider_for(stored, roles, "tls_client_auth").await
    }

    /// [`provider`] with a grantee client registered for `method`.
    async fn provider_for(
        stored: Option<ServiceGrant>,
        roles: &'static [&'static str],
        method: &str,
    ) -> crate::provider::ProviderBuilder {
        let mut grants = MockServiceGrantProvider::default();
        grants
            .expect_get_service_grant()
            .returning(move |_, _, _| Ok(stored.clone()));
        grants
            .expect_update_service_grant()
            .returning(|_, _, _, _, _| Ok(grant(false)));
        let client = service_client(method).await;
        let mut clients = MockOauth2ClientProvider::default();
        clients
            .expect_get_by_client_id()
            .returning(move |_, _| Ok(Some(client.clone())));
        let mut resource = MockResourceProvider::default();
        resource.expect_get_project_ref().returning(|_, id| {
            Ok(Some(ProjectRef {
                id: id.to_string(),
                domain_id: "domain-1".into(),
                enabled: true,
                name: "p".into(),
                ..Default::default()
            }))
        });
        resource.expect_get_domain_ref().returning(|_, id| {
            Ok(Some(openstack_keystone_core_types::resource::DomainRef {
                id: id.to_string(),
                name: id.to_string(),
                enabled: true,
                ..Default::default()
            }))
        });
        let mut assignments = MockAssignmentProvider::default();
        assignments
            .expect_list_role_assignments()
            .returning(move |_, _| {
                Ok(roles
                    .iter()
                    .map(|r| Assignment {
                        actor_id: "user-1".into(),
                        role_id: r.to_string(),
                        role_name: Some(r.to_string()),
                        target_id: "project-1".into(),
                        r#type: AssignmentType::UserProject,
                        inherited: false,
                        implied_via: None,
                    })
                    .collect())
            });
        let mut role = MockRoleProvider::default();
        role.expect_expand_implied_roles().returning(|_, _| Ok(()));
        Provider::mocked_builder()
            .mock_service_grant(grants)
            .mock_oauth2_client(clients)
            .mock_identity(refresh_identity_mock(Some(refresh_user(true, "domain-1"))))
            .mock_resource(resource)
            .mock_assignment(assignments)
            .mock_role(role)
            .mock_oauth2_key(ok_key_mock())
    }

    async fn redeem(
        provider: crate::provider::ProviderBuilder,
        body: &str,
        interface: Interface,
        svid: Option<&str>,
    ) -> axum::response::Response {
        let state = get_mocked_state(provider, true, None).await;
        let mut req = request(body);
        req.extensions_mut().insert(interface);
        if let Some(svid) = svid {
            req.extensions_mut().insert(SpiffeId::new(svid).unwrap());
        }
        openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state)
            .as_service()
            .oneshot(req)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn test_redeem() {
        let response = redeem(
            provider(Some(grant(true)), &["member", "admin"]).await,
            BODY,
            Interface::Internal,
            Some(SVID),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["cache-control"], "no-store");
        let body = json_body(response).await;
        assert!(body.get("refresh_token").is_none());
        let claims = jwt_claims(body["access_token"].as_str().unwrap());
        assert_eq!(claims["sub"], "user-1");
        assert_eq!(claims["client_id"], "client-1");
        assert_eq!(claims["amr"], serde_json::json!(["service_grant"]));
        assert_eq!(claims["act"]["sub"], SVID);
        assert_eq!(claims["act"]["sub_type"], "spiffe");
        assert_eq!(claims["delegation_context"]["auth_method"], "service_grant");
        assert_eq!(claims["delegation_context"]["grant_id"], "g1");
        assert_eq!(
            claims["delegation_context"]["delegated_project_id"],
            "project-1"
        );
        assert_eq!(claims["project_id"], "project-1");
        assert_eq!(claims["roles"], serde_json::json!(["member"]));
    }

    /// A token never outlives the grant it was minted from.
    #[tokio::test]
    async fn test_redeem_token_does_not_outlive_grant() {
        let expires_at = Utc::now() + chrono::Duration::seconds(120);
        let mut stored = grant(true);
        stored.expires_at = Some(expires_at);
        let response = redeem(
            provider(Some(stored), &["member"]).await,
            BODY,
            Interface::Internal,
            Some(SVID),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        assert!(body["expires_in"].as_i64().unwrap() <= 120);
        let claims = jwt_claims(body["access_token"].as_str().unwrap());
        assert!(claims["exp"].as_i64().unwrap() <= expires_at.timestamp());
    }

    /// Only an X.509-SVID on the internal interface authenticates.
    #[tokio::test]
    async fn test_redeem_requires_internal_svid() {
        for (interface, svid) in [(Interface::Internal, None), (Interface::Public, Some(SVID))] {
            let response = redeem(
                provider(Some(grant(true)), &["member"]).await,
                BODY,
                interface,
                svid,
            )
            .await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
            assert_eq!(json_body(response).await["error"], "invalid_client");
        }
    }

    #[tokio::test]
    async fn test_redeem_rejects_other_svid() {
        let response = redeem(
            provider(Some(grant(true)), &["member"]).await,
            BODY,
            Interface::Internal,
            Some("spiffe://td/service/nova/host/h1"),
        )
        .await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(json_body(response).await["error"], "invalid_client");
    }

    /// Send `body` and return the audit event the refusal left.
    async fn refused_event(
        provider: crate::provider::ProviderBuilder,
        body: &str,
        interface: Interface,
        svid: Option<&str>,
    ) -> serde_json::Value {
        let (state, mut receivers) =
            openstack_keystone_core::api::tests::get_mocked_state_with_audit(provider, true, {
                let mut config = openstack_keystone_config::Config::default();
                config.oauth2.allow_host_header_issuer = true;
                config
            })
            .await;
        let mut req = request(body);
        req.extensions_mut().insert(interface);
        if let Some(svid) = svid {
            req.extensions_mut().insert(SpiffeId::new(svid).unwrap());
        }
        let response = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state)
            .as_service()
            .oneshot(req)
            .await
            .unwrap();
        let status = response.status();
        assert!(
            status.is_client_error(),
            "{status} {}",
            json_body(response).await
        );
        let event = receivers
            .perimeter
            .try_recv()
            .expect("a refusal must leave an audit record");
        serde_json::to_value(&event).unwrap()
    }

    /// An authenticated caller's refusal records the SPIFFE ID, the grant and
    /// the authentication method, with the error code as the reason.
    #[tokio::test]
    async fn test_refusal_audit_carries_authenticated_context() {
        let event = refused_event(
            provider(None, &["member"]).await,
            BODY,
            Interface::Internal,
            Some(SVID),
        )
        .await;
        assert_eq!(event["outcome"], "failure");
        assert_eq!(event["reason"]["reasonCode"], "invalid_grant");
        let sg = event["attachments"]
            .as_array()
            .unwrap()
            .iter()
            .find(|a| a["name"] == "service_grant")
            .expect("service_grant attachment");
        assert_eq!(sg["content"]["grant_id"], "g1");
        assert_eq!(sg["content"]["actor_spiffe_id"], SVID);
        assert_eq!(sg["content"]["auth_method"], "tls_client_auth");
    }

    /// A refusal before authentication has no service grant attachment.
    #[tokio::test]
    async fn test_refusal_audit_before_authentication_has_no_grant() {
        let event = refused_event(
            provider(Some(grant(true)), &["member"]).await,
            BODY,
            Interface::Public,
            None,
        )
        .await;
        assert_eq!(event["outcome"], "failure");
        assert!(
            event["attachments"]
                .as_array()
                .unwrap()
                .iter()
                .all(|a| a["name"] != "service_grant")
        );
    }

    #[tokio::test]
    async fn test_redeem_missing_grant_id() {
        let response = redeem(
            provider(Some(grant(true)), &["member"]).await,
            "grant_type=urn%3Aopenstack%3Aparams%3Aoauth%3Agrant-type%3Aservice-grant",
            Interface::Internal,
            Some(SVID),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(response).await["error"], "invalid_request");
    }

    #[tokio::test]
    async fn test_redeem_unknown_grant() {
        let response = redeem(
            provider(None, &["member"]).await,
            BODY,
            Interface::Internal,
            Some(SVID),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(response).await["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn test_redeem_disabled_or_role_lost_is_forbidden() {
        const MEMBER: &[&str] = &["member"];
        const ADMIN: &[&str] = &["admin"];
        for (stored, roles) in [(grant(false), MEMBER), (grant(true), ADMIN)] {
            let response = redeem(
                provider(Some(stored), roles).await,
                BODY,
                Interface::Internal,
                Some(SVID),
            )
            .await;
            assert_eq!(response.status(), StatusCode::FORBIDDEN);
        }
    }

    #[tokio::test]
    async fn test_redeem_roles_outside_grant() {
        let response = redeem(
            provider(Some(grant(true)), &["member"]).await,
            &format!("{BODY}&roles=admin"),
            Interface::Internal,
            Some(SVID),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(response).await["error"], "invalid_request");
    }

    // --- JWT-SVID `private_key_jwt` on the public interface (ADR 0036 §5.1)

    use std::sync::Arc;
    use std::time::Duration;

    use async_trait::async_trait;
    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
    use openstack_keystone_config::{JwtSvidBundle, JwtSvidBundleSource};
    use openstack_keystone_core::oauth2_client::assertion_replay::{
        AssertionReplayCache, AssertionReplayLimits,
    };
    use openstack_keystone_core::oauth2_client::jwt_svid_auth::JwtSvidRuntime;
    use openstack_keystone_core::spiffe_bundle::{
        BundleCacheConfig, BundleFetcher, SpiffeBundleCache,
    };
    use openstack_keystone_key_repository::asymmetric::{
        ActiveKeys, SigningAlgorithm, generate_keypair, to_encoding_key,
    };

    const AUD: &str = "keystone-oauth2";
    const ASSERTION_TYPE: &str = "urn%3Aietf%3Aparams%3Aoauth%3Aclient-assertion-type%3Ajwt-bearer";

    struct Signer {
        kid: String,
        key: EncodingKey,
        bundle: Vec<u8>,
    }

    fn signer() -> Signer {
        openstack_keystone_jwt_crypto::install().unwrap();
        let material = generate_keypair(SigningAlgorithm::Es256).unwrap();
        let jwks = openstack_keystone_core::oauth2_key::jwks::active_keys_to_jwk_set(&ActiveKeys {
            primary: material.clone(),
            previous: None,
        })
        .unwrap();
        let mut doc = serde_json::to_value(&jwks).unwrap();
        for key in doc["keys"].as_array_mut().unwrap() {
            key["use"] = "jwt-svid".into();
        }
        Signer {
            kid: material.kid.clone(),
            key: to_encoding_key(&material).unwrap(),
            bundle: serde_json::to_vec(&doc).unwrap(),
        }
    }

    fn assertion(signer: &Signer, sub: &str, aud: &str, ttl: i64) -> String {
        let now = Utc::now().timestamp();
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(signer.kid.clone());
        encode(
            &header,
            &serde_json::json!({"sub": sub, "aud": [aud], "iat": now, "exp": now + ttl}),
            &signer.key,
        )
        .unwrap()
    }

    struct Bundle(Result<Vec<u8>, String>);

    #[async_trait]
    impl BundleFetcher for Bundle {
        async fn fetch(&self, _: &JwtSvidBundleSource) -> Result<Vec<u8>, String> {
            self.0.clone()
        }
    }

    fn svid_runtime(bundle: Result<Vec<u8>, String>) -> Arc<JwtSvidRuntime> {
        let bundles = SpiffeBundleCache::new(
            &[JwtSvidBundle {
                trust_domain: "td".into(),
                source: JwtSvidBundleSource::File("/unused".into()),
            }],
            Arc::new(Bundle(bundle)),
            BundleCacheConfig {
                refresh_interval: Duration::from_secs(300),
                max_staleness: Duration::from_secs(3600),
            },
        );
        let replay = AssertionReplayCache::local(AssertionReplayLimits {
            max_per_issuer: 100,
            max_per_domain: 100,
            max_total: 100,
        });
        let config = openstack_keystone_config::Oauth2Provider {
            jwt_svid_audience: Some(AUD.into()),
            ..Default::default()
        };
        Arc::new(
            JwtSvidRuntime::from_config(&config, bundles, replay)
                .unwrap()
                .unwrap(),
        )
    }

    fn jwt_body(assertion: &str) -> String {
        format!("{BODY}&client_assertion_type={ASSERTION_TYPE}&client_assertion={assertion}")
    }

    /// Send `body` to a state that may carry a JWT-SVID runtime.
    async fn send(
        state: &crate::keystone::ServiceState,
        body: &str,
        interface: Interface,
        svid: Option<&str>,
    ) -> axum::response::Response {
        let mut req = request(body);
        req.extensions_mut().insert(interface);
        if let Some(svid) = svid {
            req.extensions_mut().insert(SpiffeId::new(svid).unwrap());
        }
        openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state.clone())
            .as_service()
            .oneshot(req)
            .await
            .unwrap()
    }

    async fn jwt_state(
        stored: Option<ServiceGrant>,
        method: &str,
        runtime: Option<Arc<JwtSvidRuntime>>,
    ) -> crate::keystone::ServiceState {
        let state =
            get_mocked_state(provider_for(stored, &["member"], method).await, true, None).await;
        state.set_jwt_svid_runtime(runtime).await;
        state
    }

    #[tokio::test]
    async fn test_redeem_with_jwt_svid_on_the_public_interface() {
        let s = signer();
        let state = jwt_state(
            Some(grant(true)),
            "private_key_jwt",
            Some(svid_runtime(Ok(s.bundle.clone()))),
        )
        .await;
        let body = jwt_body(&assertion(&s, SVID, AUD, 300));
        let response = send(&state, &body, Interface::Public, None).await;
        assert_eq!(response.status(), StatusCode::OK);
        let claims = jwt_claims(json_body(response).await["access_token"].as_str().unwrap());
        assert_eq!(claims["sub"], "user-1");
        assert_eq!(claims["act"]["sub"], SVID);
        assert_eq!(claims["act"]["sub_type"], "spiffe");
        assert_eq!(claims["delegation_context"]["grant_id"], "g1");
    }

    /// The same assertion cannot be used twice. A grant refused before
    /// anything is minted or disabled leaves the assertion unspent.
    #[tokio::test]
    async fn test_jwt_svid_assertion_is_single_use() {
        let s = signer();
        let state = jwt_state(
            Some(grant(true)),
            "private_key_jwt",
            Some(svid_runtime(Ok(s.bundle.clone()))),
        )
        .await;
        let body = jwt_body(&assertion(&s, SVID, AUD, 300));
        assert_eq!(
            send(&state, &body, Interface::Public, None).await.status(),
            StatusCode::OK
        );
        let again = send(&state, &body, Interface::Public, None).await;
        assert_eq!(again.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(json_body(again).await["error"], "invalid_client");

        // A disabled grant answers 403 and does not spend the assertion.
        let state = jwt_state(
            Some(grant(false)),
            "private_key_jwt",
            Some(svid_runtime(Ok(s.bundle.clone()))),
        )
        .await;
        let body = jwt_body(&assertion(&s, SVID, AUD, 300));
        assert_eq!(
            send(&state, &body, Interface::Public, None).await.status(),
            StatusCode::FORBIDDEN
        );
        assert_eq!(
            send(&state, &body, Interface::Public, None).await.status(),
            StatusCode::FORBIDDEN
        );
    }

    #[tokio::test]
    async fn test_jwt_svid_is_refused_when_it_does_not_authenticate() {
        let s = signer();
        let other = signer();
        let good = assertion(&s, SVID, AUD, 300);
        let cases: Vec<(&str, String, &str, Option<Arc<JwtSvidRuntime>>)> = vec![
            // Not enabled: no runtime installed.
            ("disabled", jwt_body(&good), "private_key_jwt", None),
            // Client registered for mTLS cannot be authenticated by a JWT.
            (
                "tls client",
                jwt_body(&good),
                "tls_client_auth",
                Some(svid_runtime(Ok(s.bundle.clone()))),
            ),
            (
                "wrong audience",
                jwt_body(&assertion(&s, SVID, "other", 300)),
                "private_key_jwt",
                Some(svid_runtime(Ok(s.bundle.clone()))),
            ),
            (
                "one hour ttl",
                jwt_body(&assertion(&s, SVID, AUD, 3600)),
                "private_key_jwt",
                Some(svid_runtime(Ok(s.bundle.clone()))),
            ),
            // Signed by a key the bundle does not hold.
            (
                "foreign key",
                jwt_body(&assertion(&other, SVID, AUD, 300)),
                "private_key_jwt",
                Some(svid_runtime(Ok(s.bundle.clone()))),
            ),
            // A SPIFFE ID that is not the grantee's.
            (
                "other workload",
                jwt_body(&assertion(&s, "spiffe://td/service/nova/host/h1", AUD, 300)),
                "private_key_jwt",
                Some(svid_runtime(Ok(s.bundle.clone()))),
            ),
            (
                "other trust domain",
                jwt_body(&assertion(
                    &s,
                    "spiffe://other/service/heat-engine/host/h1",
                    AUD,
                    300,
                )),
                "private_key_jwt",
                Some(svid_runtime(Ok(s.bundle.clone()))),
            ),
            (
                "wrong assertion type",
                format!("{BODY}&client_assertion_type=bogus&client_assertion={good}"),
                "private_key_jwt",
                Some(svid_runtime(Ok(s.bundle.clone()))),
            ),
            (
                "with a client secret",
                format!("{}&client_secret=s3cr3t", jwt_body(&good)),
                "private_key_jwt",
                Some(svid_runtime(Ok(s.bundle.clone()))),
            ),
        ];
        for (name, body, method, runtime) in cases {
            let state = jwt_state(Some(grant(true)), method, runtime).await;
            let response = send(&state, &body, Interface::Public, None).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED, "{name}");
            assert_eq!(
                json_body(response).await["error"],
                "invalid_client",
                "{name}"
            );
        }
    }

    /// An assertion is for the public interface; next to an X.509-SVID, or on
    /// the internal interface, it is refused.
    #[tokio::test]
    async fn test_jwt_svid_is_refused_on_the_internal_interface() {
        let s = signer();
        let state = jwt_state(
            Some(grant(true)),
            "private_key_jwt",
            Some(svid_runtime(Ok(s.bundle.clone()))),
        )
        .await;
        let body = jwt_body(&assertion(&s, SVID, AUD, 300));
        for svid in [None, Some(SVID)] {
            let response = send(&state, &body, Interface::Internal, svid).await;
            assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
        }
    }

    /// A bundle that cannot be had never lets an assertion through.
    #[tokio::test]
    async fn test_jwt_svid_bundle_outage_is_503_with_retry_after() {
        let s = signer();
        let state = jwt_state(
            Some(grant(true)),
            "private_key_jwt",
            Some(svid_runtime(Err("connection refused".into()))),
        )
        .await;
        let body = jwt_body(&assertion(&s, SVID, AUD, 300));
        let response = send(&state, &body, Interface::Public, None).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert!(response.headers().contains_key("retry-after"));
    }

    /// The X.509 path is unchanged, and a `private_key_jwt` client does not
    /// authenticate with it.
    #[tokio::test]
    async fn test_x509_svid_does_not_authenticate_a_private_key_jwt_client() {
        let state = jwt_state(Some(grant(true)), "private_key_jwt", None).await;
        let response = send(&state, BODY, Interface::Internal, Some(SVID)).await;
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }
}
