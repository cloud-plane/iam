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
//! RFC 8693 Token Exchange grant.

use std::collections::HashSet;

use axum::{http::HeaderMap, response::Response};
use governor::clock::Clock as _;

use openstack_keystone_core::auth::ExecutionContext;
use openstack_keystone_core_types::catalog::ServiceListParameters;
use openstack_keystone_core_types::oauth2_client::{Audience, GrantType};

use crate::keystone::ServiceState;

use super::common::*;
use super::exchange_request::{JWT_TOKEN_TYPE, validate_exchange_request};
use super::{Oauth2TokenError, TokenForm};

/// RFC 8693 Token Exchange grant for a client authenticating with its own
/// credentials (ADR 0026 §12): an external IdP JWT is run through the mapping
/// engine. Gating: the exchanging client must hold `token-exchange` in its own
/// `grant_types` -- SystemAdmin-only to enable, mirroring `pre_authorized`'s
/// gating (ADR 0026 §5), enforced at client create/update time, not here.
pub(super) async fn handle_token_exchange_grant(
    state: &ServiceState,
    domain_id: &str,
    headers: &HeaderMap,
    peer_addr: Option<std::net::SocketAddr>,
    form: &TokenForm,
    oauth2_cfg: &openstack_keystone_config::Oauth2Provider,
    correlation_id: &str,
) -> Result<Response, Oauth2TokenError> {
    let Some((client_id, client_secret)) = client_credentials_from_request(headers, form) else {
        return Err(Oauth2TokenError::invalid_request(
            "missing required parameter: client_id",
        ));
    };

    // Step 1 (ADR 0026 §7.A): pre-hash rate limit, inherited by every
    // `/token` sub-path, before any lookup or subject_token validation.
    if let Err(not_until) = state.oauth2_token_rate_limiter.check_key(&client_id) {
        let retry_after = not_until
            .wait_time_from(state.oauth2_token_rate_limiter.clock().now())
            .as_secs()
            .max(1);
        return Err(Oauth2TokenError::too_many_requests(retry_after));
    }

    let Some(subject_token) = form.subject_token.clone().filter(|token| !token.is_empty()) else {
        return Err(Oauth2TokenError::invalid_request(
            "missing required parameter: subject_token",
        ));
    };

    let scope = validate_exchange_request(form)?;

    let client = authenticate_client(
        state,
        oauth2_cfg,
        domain_id,
        &client_id,
        client_secret.as_deref(),
    )
    .await?;
    check_token_endpoint_auth_method(&client, headers, form)?;
    if !client.grant_types.contains(&GrantType::TokenExchange) {
        return Err(Oauth2TokenError::unauthorized_client(
            "client is not authorized to use the token-exchange grant",
        ));
    }

    if form.scope.is_some() && !client.allowed_scopes.contains(&scope) {
        return Err(Oauth2TokenError::invalid_scope(
            "requested scope exceeds the client's allowed_scopes",
        ));
    }

    // Only an external IdP JWT is exchanged here. Keystone's own tokens are
    // exchanged on behalf of a user by a service with an X.509-SVID (ADR 0036
    // section 6), never by a client for itself.
    if form.subject_token_type.as_deref() != Some(JWT_TOKEN_TYPE) {
        return Err(Oauth2TokenError::invalid_request(
            "only an external JWT can be exchanged: subject_token_type must be \
             urn:ietf:params:oauth:token-type:jwt",
        ));
    }

    // The exchanged token is bound to the key of the proof, when the client
    // sends one or the effective mode demands it (ADR 0043 §4). Checked
    // before the subject token, so a nonce challenge costs no validation.
    let confirmation = super::dpop::bind_token_request(
        state,
        domain_id,
        headers,
        peer_addr,
        &client,
        openstack_keystone_config::DpopMode::Disabled,
        super::dpop::SourceLimit::Pending,
    )
    .await?;

    super::external_assertion::handle_external_assertion_exchange(
        state,
        domain_id,
        headers,
        correlation_id,
        form,
        &client,
        subject_token,
        confirmation,
        scope,
        oauth2_cfg,
    )
    .await
}

/// Upper bound on `audience` values per request; there are far fewer service
/// types than this in any deployment.
const MAX_AUDIENCE_VALUES: usize = 16;

/// Resolve the RFC 8693 `audience` request values (ADR 0036 §7.1) to the
/// `aud` claim: the control-plane default when none was requested, otherwise
/// the narrowing to the requested service types. Each value must be a service
/// type present in the catalog, so no token is minted that no service accepts.
pub(super) async fn requested_audience(
    state: &ServiceState,
    requested: &[String],
) -> Result<Audience, Oauth2TokenError> {
    if requested.is_empty() {
        return Ok(Audience::control_plane());
    }
    if requested.len() > MAX_AUDIENCE_VALUES {
        return Err(Oauth2TokenError::invalid_target("too many audience values"));
    }
    if requested.iter().any(String::is_empty) {
        return Err(Oauth2TokenError::invalid_target(
            "audience must not be empty",
        ));
    }
    let exec = ExecutionContext::internal(state);
    let known: HashSet<String> = state
        .provider
        .get_catalog_provider()
        .list_services(&exec, &ServiceListParameters::default())
        .await
        .map_err(|e| {
            tracing::warn!(error = %e, "oauth2 token exchange audience lookup failed");
            Oauth2TokenError::internal("token issuance failed")
        })?
        .into_iter()
        .filter(|service| service.enabled)
        .filter_map(|service| service.r#type)
        .collect();
    let mut service_types: Vec<&str> = Vec::new();
    for value in requested {
        if !known.contains(value) {
            return Err(Oauth2TokenError::invalid_target(format!(
                "audience `{value}` is not a known service type"
            )));
        }
        service_types.push(value);
    }
    Ok(Audience::narrowed(&service_types))
}

#[cfg(test)]
mod tests {

    use axum::http::StatusCode;
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};

    use tower::ServiceExt;
    use tower_http::trace::TraceLayer;

    use httpmock::prelude::MockServer;
    use openstack_keystone_core_types::catalog::Service;
    use openstack_keystone_core_types::oauth2_client as provider_types;

    use crate::api::tests::get_mocked_state;
    use crate::api::v4::oauth2::openapi_router;
    use crate::api::v4::oauth2::token::test_fixtures::{
        confidential_client, dpop_proof, dpop_test_jkt, json_body, request,
    };

    use crate::api::v4::oauth2::token::external_assertion::tests::{
        EXTERNAL_ISSUER, assertion_audience, assertion_token, jwks_server, test_idp, test_provider,
    };
    use crate::federation::api::oidc_utils::fixtures::TEST_KID;
    use crate::oauth2_client::MockOauth2ClientProvider;

    use crate::provider::Provider;

    async fn token_exchange_client() -> provider_types::OAuth2ClientResource {
        provider_types::OAuth2ClientResource {
            grant_types: vec![provider_types::GrantType::TokenExchange],
            ..confidential_client().await
        }
    }

    fn jwt_payload(access_token: &str) -> serde_json::Value {
        let payload = access_token.split('.').nth(1).unwrap();
        let bytes = URL_SAFE_NO_PAD.decode(payload).unwrap();
        serde_json::from_slice(&bytes).unwrap()
    }

    /// A state that accepts one external assertion, with a catalog that knows
    /// exactly the `compute` and `network` services, and the form exchanging
    /// that assertion.
    async fn external_exchange(
        scopes: Vec<String>,
        mode: openstack_keystone_config::DpopMode,
        exchanges: usize,
    ) -> (crate::keystone::ServiceState, String, MockServer) {
        let (server, jwks_url) = jwks_server().await;
        let idp = test_idp(EXTERNAL_ISSUER, &jwks_url);
        let mut client = token_exchange_client().await;
        client.allowed_scopes = scopes;

        let mut catalog_mock = crate::catalog::MockCatalogProvider::default();
        catalog_mock.expect_list_services().returning(|_, _| {
            Ok(["compute", "network"]
                .into_iter()
                .map(|t| Service {
                    enabled: true,
                    extra: Default::default(),
                    id: format!("svc-{t}"),
                    r#type: Some(t.to_string()),
                })
                .collect())
        });
        let provider = test_provider(EXTERNAL_ISSUER, Some(idp), true, exchanges, client, mode)
            .await
            .mock_catalog(catalog_mock);
        let mut config = openstack_keystone_config::Config::default();
        config.oauth2.allow_host_header_issuer = true;
        config.oauth2.allow_per_node_external_assertion_replay = true;
        config.oauth2.dpop = mode;
        config.mapping.cluster_salt = Some("dpop-test-salt".to_string().into());
        let state = openstack_keystone_core::api::tests::get_mocked_state_with_config(
            provider, true, None, config,
        )
        .await;
        let (token, _) = assertion_token(
            EXTERNAL_ISSUER,
            &assertion_audience(),
            "assertion-1",
            TEST_KID,
        );
        (state, format!("{EXCHANGE_FORM}{token}"), server)
    }

    /// Run a token-exchange request with `extra` appended to the form body.
    async fn exchange_with(extra: &str) -> axum::response::Response {
        exchange_with_client_scopes(extra, vec!["openstack:api".to_string()], 1).await
    }

    /// Like [`exchange_with`], for a request refused before the assertion is
    /// used.
    async fn refused_with(extra: &str) -> axum::response::Response {
        exchange_with_client_scopes(extra, vec!["openstack:api".to_string()], 0).await
    }

    async fn exchange_with_client_scopes(
        extra: &str,
        scopes: Vec<String>,
        exchanges: usize,
    ) -> axum::response::Response {
        let (state, form, _server) = external_exchange(
            scopes,
            openstack_keystone_config::DpopMode::Disabled,
            exchanges,
        )
        .await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);
        api.as_service()
            .oneshot(request(&format!("{form}{extra}")))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn test_token_exchange_accepts_requested_access_token_type_and_scope() {
        let response = exchange_with("&requested_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aaccess_token&scope=openstack%3Aapi").await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        assert_eq!(
            body["issued_token_type"],
            super::super::exchange_request::ACCESS_TOKEN_TYPE
        );
        assert_eq!(body["scope"], "openstack:api");
        let claims = jwt_payload(body["access_token"].as_str().unwrap());
        assert_eq!(claims["roles"], serde_json::json!(["member"]));
    }

    async fn assert_rejected_parameters(extra: &str, code: &str) {
        let state = get_mocked_state(Provider::mocked_builder(), true, None).await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);
        let response = api.as_service().oneshot(request(&format!(
            "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&client_id=client-1&client_secret=s3cr3t&subject_token=some-existing-token&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt{extra}"
        ))).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{extra}");
        assert_eq!(response.headers()["cache-control"], "no-store");
        let body = json_body(response).await;
        assert_eq!(body["error"], code, "{extra}: {body}");
        assert!(body.get("access_token").is_none(), "{body}");
    }

    #[tokio::test]
    async fn test_token_exchange_rejects_unsupported_requested_token_types() {
        for value in [
            "",
            "urn:ietf:params:oauth:token-type:jwt",
            "urn:example:unknown",
        ] {
            assert_rejected_parameters(
                &format!("&requested_token_type={value}"),
                "invalid_request",
            )
            .await;
        }
    }

    #[tokio::test]
    async fn test_token_exchange_rejects_actor_token() {
        for value in ["", "actor"] {
            assert_rejected_parameters(&format!("&actor_token={value}"), "invalid_request").await;
        }
    }

    #[tokio::test]
    async fn test_token_exchange_rejects_actor_token_type() {
        for value in ["", "urn:ietf:params:oauth:token-type:jwt"] {
            assert_rejected_parameters(&format!("&actor_token_type={value}"), "invalid_request")
                .await;
        }
        assert_rejected_parameters(
            "&actor_token=actor&actor_token_type=urn:ietf:params:oauth:token-type:jwt",
            "invalid_request",
        )
        .await;
    }

    #[tokio::test]
    async fn test_token_exchange_rejects_resource_even_if_empty_or_repeated() {
        for extra in [
            "&resource=",
            "&resource=https%3A%2F%2Fservice.example",
            "&resource=a&resource=b",
        ] {
            assert_rejected_parameters(extra, "invalid_target").await;
        }
    }

    #[tokio::test]
    async fn test_token_exchange_rejects_unsupported_scope_without_issuing_token() {
        for extra in [
            "&scope=",
            "&scope=openid",
            "&scope=openstack%3Aapi%20admin",
            "&scope=openstack%3Aapi%09",
        ] {
            assert_rejected_parameters(extra, "invalid_scope").await;
        }
    }

    #[tokio::test]
    async fn test_token_exchange_rejects_empty_audience() {
        let response = refused_with("&audience=").await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(response).await["error"], "invalid_target");
    }

    #[tokio::test]
    async fn test_token_exchange_explicit_scope_must_be_allowed_for_client() {
        let response = exchange_with_client_scopes("&scope=openstack:api", vec![], 0).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = json_body(response).await;
        assert_eq!(body["error"], "invalid_scope");
        assert!(body.get("access_token").is_none());
    }

    /// A client cannot exchange Keystone's own tokens for itself.
    #[tokio::test]
    async fn test_token_exchange_rejects_keystone_subject_token_types() {
        for subject_type in [
            super::super::exchange_request::ACCESS_TOKEN_TYPE,
            super::super::exchange_request::KEYSTONE_TOKEN_TYPE,
        ] {
            let client = token_exchange_client().await;
            let mut clients = MockOauth2ClientProvider::default();
            clients
                .expect_get_by_client_id()
                .returning(move |_, _| Ok(Some(client.clone())));
            let mut tokens = crate::token::MockTokenProvider::default();
            tokens.expect_validate_to_context().never();
            let state = get_mocked_state(
                Provider::mocked_builder()
                    .mock_oauth2_client(clients)
                    .mock_token(tokens),
                true,
                None,
            )
            .await;
            let mut api = openapi_router().with_state(state);
            let response = api.as_service().oneshot(request(&format!(
                "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=client-1&client_secret=s3cr3t&subject_token=subject&subject_token_type={subject_type}"
            ))).await.unwrap();
            assert_eq!(response.status(), StatusCode::BAD_REQUEST);
            let body = json_body(response).await;
            assert_eq!(body["error"], "invalid_request", "{body}");
            assert!(body.get("access_token").is_none());
        }
    }

    #[tokio::test]
    async fn test_token_exchange_default_audience_is_control_plane() {
        let response = exchange_with("").await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        let claims = jwt_payload(body["access_token"].as_str().unwrap());
        assert_eq!(claims["aud"], "openstack-apis");
    }

    #[tokio::test]
    async fn test_token_exchange_audience_narrows_to_service_types() {
        let response = exchange_with("&audience=compute&audience=network").await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        let claims = jwt_payload(body["access_token"].as_str().unwrap());
        assert_eq!(
            claims["aud"],
            serde_json::json!(["openstack-apis:compute", "openstack-apis:network"])
        );

        let response = exchange_with("&audience=compute").await;
        let claims = jwt_payload(json_body(response).await["access_token"].as_str().unwrap());
        assert_eq!(claims["aud"], "openstack-apis:compute");
    }

    #[tokio::test]
    async fn test_token_exchange_unknown_audience_is_invalid_target() {
        let response = refused_with("&audience=compute&audience=nonexistent").await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(response).await["error"], "invalid_target");

        // The retired domain-bound form is not a service type either.
        let response = refused_with("&audience=openstack-apis%3Adomain-1").await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(response).await["error"], "invalid_target");

        let response = refused_with("&audience=").await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(response).await["error"], "invalid_target");
    }

    #[tokio::test]
    async fn test_token_exchange_audience_count_is_bounded() {
        let many = (0..=super::MAX_AUDIENCE_VALUES)
            .map(|i| format!("&audience=svc{i}"))
            .collect::<String>();
        let response = refused_with(&many).await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(response).await["error"], "invalid_target");
    }

    #[tokio::test]
    async fn test_token_exchange_missing_subject_token_is_invalid_request() {
        let state2 = get_mocked_state(Provider::mocked_builder(), true, None).await;
        let mut api2 = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state2);

        let response = api2
            .as_service()
            .oneshot(request(
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&client_id=client-1&client_secret=s3cr3t",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(response).await["error"], "invalid_request");
    }

    #[tokio::test]
    async fn test_token_exchange_empty_subject_token_is_invalid_request() {
        let state = get_mocked_state(Provider::mocked_builder(), true, None).await;
        let mut api = openapi_router().with_state(state);
        let response = api.as_service().oneshot(request(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=client-1&client_secret=s3cr3t&subject_token=&subject_token_type=urn:ietf:params:oauth:token-type:access_token"
        )).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = json_body(response).await;
        assert_eq!(body["error"], "invalid_request");
        assert_eq!(
            body["error_description"],
            "missing required parameter: subject_token"
        );
    }

    #[tokio::test]
    async fn test_token_exchange_missing_subject_token_type_is_invalid_request() {
        let state = get_mocked_state(Provider::mocked_builder(), true, None).await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);

        let response = api
            .as_service()
            .oneshot(request(
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&client_id=client-1&client_secret=s3cr3t&subject_token=some-existing-token",
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = json_body(response).await;
        assert_eq!(body["error"], "invalid_request");
        assert_eq!(
            body["error_description"],
            "missing required parameter: subject_token_type"
        );
    }

    #[tokio::test]
    async fn test_token_exchange_empty_subject_token_type_is_invalid_request() {
        let state = get_mocked_state(Provider::mocked_builder(), true, None).await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);

        let response = api
            .as_service()
            .oneshot(request(
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&client_id=client-1&client_secret=s3cr3t&subject_token=some-existing-token&subject_token_type=",
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = json_body(response).await;
        assert_eq!(body["error"], "invalid_request");
        assert_eq!(
            body["error_description"],
            "subject_token_type `` is not supported"
        );
    }

    #[tokio::test]
    async fn test_token_exchange_rate_limit_precedes_subject_token_type_validation() {
        let mut config = openstack_keystone_config::Config::default();
        config.oauth2.token_rate_limit_burst_size = 1;
        config.oauth2.token_rate_limit_replenish_per_minute = 1;
        config.oauth2.allow_host_header_issuer = true;
        config.mapping.cluster_salt = Some("token-exchange-rate-limit-test".to_string().into());
        let state = openstack_keystone_core::api::tests::get_mocked_state_with_config(
            Provider::mocked_builder(),
            true,
            None,
            config,
        )
        .await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);
        let form = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&client_id=client-1&client_secret=s3cr3t&subject_token=some-existing-token&subject_token_type=";

        // The invalid type must still consume the client's single burst token.
        let first = api.as_service().oneshot(request(form)).await.unwrap();
        assert_eq!(first.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(first).await["error"], "invalid_request");

        let second = api.as_service().oneshot(request(form)).await.unwrap();
        assert_eq!(second.status(), StatusCode::TOO_MANY_REQUESTS);
        assert!(second.headers().contains_key("retry-after"));
        assert_eq!(
            json_body(second).await["error_description"],
            "rate limit exceeded"
        );
    }

    #[tokio::test]
    async fn test_token_exchange_unsupported_subject_token_type_is_invalid_request() {
        let state = get_mocked_state(Provider::mocked_builder(), true, None).await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);

        let response = api
            .as_service()
            .oneshot(request(
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&client_id=client-1&client_secret=s3cr3t&subject_token=some-existing-token&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Aunsupported",
            ))
            .await
            .unwrap();

        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = json_body(response).await;
        assert_eq!(body["error"], "invalid_request");
        assert_eq!(
            body["error_description"],
            "subject_token_type `urn:ietf:params:oauth:token-type:unsupported` is not supported"
        );
    }

    #[tokio::test]
    async fn test_token_exchange_client_without_grant_is_unauthorized() {
        // `confidential_client()` only holds `ClientCredentials`, not
        // `TokenExchange`.
        let client = confidential_client().await;
        let mut client_mock = MockOauth2ClientProvider::default();
        client_mock
            .expect_effective_dpop_mode()
            .returning(|_, _, _| Ok(openstack_keystone_config::DpopMode::Disabled));
        client_mock
            .expect_get_by_client_id()
            .returning(move |_, _| Ok(Some(client.clone())));

        let provider = Provider::mocked_builder().mock_oauth2_client(client_mock);
        let state = get_mocked_state(provider, true, None).await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);

        let response = api
            .as_service()
            .oneshot(request(
                "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&client_id=client-1&client_secret=s3cr3t&subject_token=x&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt",
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(response).await["error"], "unauthorized_client");
    }

    const TOKEN_URL: &str = "http://localhost/v4/oauth2/domain-1/token";
    const EXCHANGE_FORM: &str = "grant_type=urn%3Aietf%3Aparams%3Aoauth%3Agrant-type%3Atoken-exchange&client_id=client-1&client_secret=s3cr3t&subject_token_type=urn%3Aietf%3Aparams%3Aoauth%3Atoken-type%3Ajwt&subject_token=";

    fn exchange_request(
        form: &str,
        proof: Option<String>,
    ) -> axum::http::Request<axum::body::Body> {
        let mut req = request(form);
        if let Some(proof) = proof {
            req.headers_mut().insert("DPoP", proof.parse().unwrap());
        }
        req
    }

    async fn fetch_nonce(api: &mut utoipa_axum::router::OpenApiRouter, form: &str) -> String {
        let response = api
            .as_service()
            .oneshot(exchange_request(
                form,
                Some(dpop_proof(TOKEN_URL, "nonce-probe", None)),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let nonce = response.headers()["dpop-nonce"]
            .to_str()
            .unwrap()
            .to_string();
        assert_eq!(json_body(response).await["error"], "use_dpop_nonce");
        nonce
    }

    fn api_scopes() -> Vec<String> {
        vec!["openstack:api".to_string()]
    }

    #[tokio::test]
    async fn test_exchange_with_proof_issues_bound_token() {
        let (state, form, _server) = external_exchange(
            api_scopes(),
            openstack_keystone_config::DpopMode::Optional,
            1,
        )
        .await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);
        let nonce = fetch_nonce(&mut api, &form).await;

        let response = api
            .as_service()
            .oneshot(exchange_request(
                &form,
                Some(dpop_proof(TOKEN_URL, "jti-1", Some(&nonce))),
            ))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        assert_eq!(body["token_type"], "DPoP");
        assert_eq!(
            jwt_payload(body["access_token"].as_str().unwrap())["cnf"]["jkt"],
            dpop_test_jkt()
        );
    }

    #[tokio::test]
    async fn test_exchange_without_proof_stays_bearer_while_optional() {
        let (state, form, _server) = external_exchange(
            api_scopes(),
            openstack_keystone_config::DpopMode::Optional,
            1,
        )
        .await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);

        let response = api
            .as_service()
            .oneshot(exchange_request(&form, None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        assert_eq!(body["token_type"], "Bearer");
        assert!(
            jwt_payload(body["access_token"].as_str().unwrap())
                .get("cnf")
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_exchange_without_proof_is_rejected_while_required() {
        // The subject token is never used: the proof is checked first.
        let (state, form, _server) = external_exchange(
            api_scopes(),
            openstack_keystone_config::DpopMode::Required,
            0,
        )
        .await;
        let mut api = openapi_router()
            .layer(TraceLayer::new_for_http())
            .with_state(state);

        let response = api
            .as_service()
            .oneshot(exchange_request(&form, None))
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(response).await["error"], "invalid_dpop_proof");
    }
}
