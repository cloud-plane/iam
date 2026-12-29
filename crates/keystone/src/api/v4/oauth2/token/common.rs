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
//! Helpers shared by every grant handler.

use axum::http::{HeaderMap, header};
use base64::{
    Engine as _, engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use openstack_keystone_core::auth::ExecutionContext;
use openstack_keystone_core::oauth2_client::service::is_spiffe_auth_method;
use openstack_keystone_core::oauth2_client::service::{CLIENT_SECRET_BASIC, CLIENT_SECRET_POST};
use openstack_keystone_core::oauth2_client::{
    UserAccessToken, build_user_access_token_claims, crypto,
};
use openstack_keystone_core_types::identity::UserResponse;
use openstack_keystone_core_types::oauth2_client::{
    Confirmation, GrantType, OAuth2ClientResource, OPENSTACK_API_SCOPE, OidcAccessTokenClaims,
};
use openstack_keystone_key_repository::asymmetric::{jwt_algorithm, to_encoding_key};

use crate::keystone::ServiceState;

use super::{Oauth2TokenError, TokenForm};

/// `Retry-After` hint (seconds) sent while the Raft store is unavailable.
const RAFT_UNAVAILABLE_RETRY_AFTER_SECS: u64 = 5;

/// Map an OAuth2 client lookup failure to a token endpoint error: an
/// unavailable Raft store is `503 temporarily_unavailable` (RFC 6749 §5.2),
/// anything else a `500`.
pub(super) fn client_lookup_error(
    e: openstack_keystone_core_types::oauth2_client::Oauth2ClientProviderError,
) -> Oauth2TokenError {
    tracing::warn!(error = %e, "oauth2 client lookup failed");
    if matches!(
        e,
        openstack_keystone_core_types::oauth2_client::Oauth2ClientProviderError::RaftNotAvailable
    ) {
        Oauth2TokenError::temporarily_unavailable(
            "the OAuth2 provider storage is not available",
            RAFT_UNAVAILABLE_RETRY_AFTER_SECS,
        )
    } else {
        Oauth2TokenError::internal("client lookup failed")
    }
}

/// Extract `client_id`/`client_secret` via HTTP Basic (`client_secret_basic`,
/// RFC 6749 §2.3.1), falling back to the form body if no `Authorization`
/// header is present. Basic auth takes precedence when both are given, per
/// RFC 6749 §2.3.1's recommendation against accepting credentials in the
/// body when Basic is available.
pub(super) fn client_credentials_from_request(
    headers: &HeaderMap,
    form: &TokenForm,
) -> Option<(String, Option<String>)> {
    client_credentials_from_parts(
        headers,
        form.client_id.as_deref(),
        form.client_secret.as_deref(),
    )
}

/// Same as [`client_credentials_from_request`] for endpoints with their own
/// form type (e.g. RFC 7009 revocation): takes the body `client_id` /
/// `client_secret` values directly.
pub(in crate::api::v4::oauth2) fn client_credentials_from_parts(
    headers: &HeaderMap,
    body_client_id: Option<&str>,
    body_client_secret: Option<&str>,
) -> Option<(String, Option<String>)> {
    if let Some(basic) = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .and_then(|h| h.strip_prefix("Basic "))
    {
        let decoded = STANDARD.decode(basic).ok()?;
        let decoded = String::from_utf8(decoded).ok()?;
        let (client_id, client_secret) = decoded.split_once(':')?;
        return Some((client_id.to_string(), Some(client_secret.to_string())));
    }
    body_client_id.map(|client_id| {
        (
            client_id.to_string(),
            body_client_secret.map(str::to_string),
        )
    })
}

/// Refuse credentials presented by another method than the client registered
/// (RFC 6749 §2.3). Call it only after the credentials are verified, so the
/// refusal tells nothing to a caller without the secret.
///
/// Records written before registration validated the method may hold another
/// value; those confidential clients may use either method.
pub(super) fn check_token_endpoint_auth_method(
    client: &OAuth2ClientResource,
    headers: &HeaderMap,
    form: &TokenForm,
) -> Result<(), Oauth2TokenError> {
    let basic = headers
        .get(header::AUTHORIZATION)
        .and_then(|h| h.to_str().ok())
        .is_some_and(|h| h.starts_with("Basic "));
    let body = form.client_secret.as_deref().is_some_and(|s| !s.is_empty());
    let matches = if client.client_secret_hash.is_none() {
        !basic && !body
    } else {
        match client.token_endpoint_auth_method.as_str() {
            CLIENT_SECRET_BASIC => basic && !body,
            CLIENT_SECRET_POST => body && !basic,
            _ => true,
        }
    };
    if matches {
        Ok(())
    } else {
        Err(Oauth2TokenError::invalid_client(
            "client authentication failed",
        ))
    }
}

/// Rate limiter key of the SVID-authenticated grants: a bucket of its own
/// per grant `prefix` and presented SVID, never shared with the
/// `client_id`-keyed grants or with another SVID grant.
pub(super) fn rate_limit_key(prefix: &str, svid: &str) -> String {
    format!("{prefix}:{svid}")
}

/// Sign `claims` into a compact JWS using the domain's active OAuth2
/// signing key (shared by every grant that mints a token).
pub(super) async fn sign_jwt<T: Serialize>(
    state: &ServiceState,
    domain_id: &str,
    claims: &T,
) -> Result<String, Oauth2TokenError> {
    sign_jwt_typed(state, domain_id, claims, None).await
}

/// The user a human grant issues its access token to.
pub(super) struct UserGrant<'a> {
    pub client: &'a OAuth2ClientResource,
    pub issuer: &'a str,
    pub user_id: &'a str,
    /// Granted scope values.
    pub scope: &'a [String],
    pub amr: &'a [String],
    pub iat: i64,
    pub exp: i64,
    /// Refresh family minted alongside, if any.
    pub family_id: Option<String>,
    pub cnf: Option<Confirmation>,
    /// The user, when the caller has already loaded and validated it. A
    /// grant that spent a credential before signing passes it, so that no
    /// lookup can fail in between.
    pub user: Option<&'a UserResponse>,
}

/// Refuse the OpenStack scopes to a client that may no longer request them: the
/// user approved earlier, and the client may have lost one since.
pub(super) fn check_openstack_scopes_still_allowed(
    client: &OAuth2ClientResource,
    scope: &[String],
) -> Result<(), Oauth2TokenError> {
    if !client.may_request_openstack_scopes(scope) {
        return Err(Oauth2TokenError::invalid_scope(
            "the client may no longer request these openstack scopes",
        ));
    }
    Ok(())
}

/// Sign the access token of a human grant: the user's OpenStack access token
/// (who, no scope, no roles) when `openstack:api` was granted, otherwise the
/// OIDC one, which no OpenStack API accepts (ADR 0026 §4).
pub(super) async fn sign_user_access_token(
    state: &ServiceState,
    domain_id: &str,
    grant: UserGrant<'_>,
) -> Result<String, Oauth2TokenError> {
    if !grant.scope.iter().any(|s| s == OPENSTACK_API_SCOPE) {
        let claims = OidcAccessTokenClaims {
            iss: grant.issuer.to_string(),
            sub: grant.user_id.to_string(),
            aud: grant.client.client_id.clone(),
            exp: grant.exp,
            iat: grant.iat,
            nbf: grant.iat,
            jti: uuid::Uuid::new_v4().to_string(),
            scope: grant.scope.join(" "),
            token_use: "access".to_string(),
            family_id: grant.family_id,
            cnf: grant.cnf,
        };
        return sign_jwt(state, domain_id, &claims).await;
    }
    check_openstack_scopes_still_allowed(grant.client, grant.scope)?;
    let looked_up;
    let user = match grant.user {
        Some(user) => user,
        None => {
            looked_up = state
                .provider
                .get_identity_provider()
                .get_user(&ExecutionContext::internal(state), grant.user_id)
                .await
                .map_err(|e| {
                    tracing::warn!(error = %e, "oauth2 token user lookup failed");
                    Oauth2TokenError::internal("token issuance failed")
                })?
                .filter(|u| u.enabled && u.domain_id == domain_id)
                .ok_or_else(|| Oauth2TokenError::invalid_grant("the user is no longer usable"))?;
            &looked_up
        }
    };
    let claims = build_user_access_token_claims(UserAccessToken {
        client_id: &grant.client.client_id,
        issuer: grant.issuer,
        user_id: grant.user_id,
        user_name: &user.name,
        user_domain_id: &user.domain_id,
        amr: grant.amr,
        iat: grant.iat,
        exp: grant.exp,
        family_id: grant.family_id,
        cnf: grant.cnf,
        scope: grant.scope,
    });
    sign_jwt(state, domain_id, &claims).await
}

/// [`sign_jwt`] with an explicit JOSE `typ` header (e.g. `logout+jwt`).
pub(in crate::api::v4::oauth2) async fn sign_jwt_typed<T: Serialize>(
    state: &ServiceState,
    domain_id: &str,
    claims: &T,
    typ: Option<&str>,
) -> Result<String, Oauth2TokenError> {
    let signing_key = state
        .provider
        .get_oauth2_key_provider()
        .active_signing_key(state, domain_id)
        .await
        .map_err(|e| Oauth2TokenError::from_key_err(&e, "oauth2 signing key lookup failed"))?;
    let encoding_key = to_encoding_key(&signing_key).map_err(|e| {
        tracing::warn!(error = %e, "oauth2 signing key conversion failed");
        Oauth2TokenError::internal("token issuance failed")
    })?;
    let mut header = jsonwebtoken::Header::new(jwt_algorithm(signing_key.algorithm));
    header.kid = Some(openstack_keystone_key_repository::asymmetric::derive_kid(
        &signing_key.public_key_der,
    ));
    header.typ = typ.map(str::to_string).or(header.typ);
    jsonwebtoken::encode(&header, claims, &encoding_key).map_err(|e| {
        tracing::warn!(error = %e, "oauth2 token signing failed");
        Oauth2TokenError::internal("token issuance failed")
    })
}

/// Map an `id_token` claim construction failure to a token error: never a
/// partial token (ADR 0026 §4, "Claim Safety").
pub(super) fn id_token_error(
    e: openstack_keystone_core::oauth2_client::IdTokenClaimsError,
) -> Oauth2TokenError {
    tracing::error!(error = %e, "oauth2 id_token claims construction failed");
    Oauth2TokenError::internal("token issuance failed")
}

/// OIDC Core §3.2.2.10 `at_hash`: left half of `SHA-256(access_token)`,
/// base64url-encoded. Binds an `id_token` to its co-issued `access_token`.
pub(super) fn compute_at_hash(access_token: &str) -> String {
    let digest = Sha256::digest(access_token.as_bytes());
    URL_SAFE_NO_PAD.encode(&digest[..digest.len() / 2])
}

/// Authenticate a client for the `authorization_code`/`refresh_token`
/// grants, where -- unlike `client_credentials` (RFC 6749 §4.4, confidential
/// only) -- a public client (no `client_secret_hash`) is allowed: PKCE
/// stands in for client authentication on that path (ADR 0026 §1).
/// Confidential clients still must present and verify a correct secret.
/// Every rejection path burns the same Argon2id cost as a real verification
/// (ADR 0026 §7.A enumeration defense), mirroring the `client_credentials`
/// grant's posture.
pub(in crate::api::v4::oauth2) async fn authenticate_client(
    state: &ServiceState,
    oauth2_cfg: &openstack_keystone_config::Oauth2Provider,
    domain_id: &str,
    client_id: &str,
    client_secret: Option<&str>,
) -> Result<OAuth2ClientResource, Oauth2TokenError> {
    let exec = ExecutionContext::internal(state);
    let client = state
        .provider
        .get_oauth2_client_provider()
        .get_by_client_id(&exec, client_id)
        .await
        .map_err(client_lookup_error)?;

    let Some(client) = client.filter(|c| c.domain_id == domain_id) else {
        let _ = crypto::generate_dummy_hash(oauth2_cfg).await;
        return Err(Oauth2TokenError::invalid_client(
            "client authentication failed",
        ));
    };
    if !client.enabled || client.deleted_at.is_some() {
        let _ = crypto::generate_dummy_hash(oauth2_cfg).await;
        return Err(Oauth2TokenError::invalid_client(
            "client authentication failed",
        ));
    }

    // SPIFFE-authenticated clients (`tls_client_auth`, `private_key_jwt`:
    // delegatable services) authenticate by SVID, never by a secret. They
    // carry no secret, so without this they would pass as public clients
    // here and a bare `client_id` would authenticate them.
    if is_spiffe_auth_method(&client.token_endpoint_auth_method) {
        let _ = crypto::generate_dummy_hash(oauth2_cfg).await;
        return Err(Oauth2TokenError::invalid_client(
            "client authentication failed",
        ));
    }

    match (client.client_secret_hash.as_deref(), client_secret) {
        (Some(hash), Some(secret)) => {
            let verified = crypto::verify_secret(secret, hash).await.map_err(|e| {
                tracing::warn!(error = %e, "oauth2 client secret argon2 verification errored");
                Oauth2TokenError::internal("client authentication failed")
            })?;
            if !verified {
                return Err(Oauth2TokenError::invalid_client(
                    "client authentication failed",
                ));
            }
        }
        (Some(_hash), None) => {
            // Confidential client must authenticate even on this grant.
            let _ = crypto::generate_dummy_hash(oauth2_cfg).await;
            return Err(Oauth2TokenError::invalid_client(
                "client authentication failed",
            ));
        }
        (None, _) => {
            // Public client: no secret to verify. PKCE (authorization_code)
            // or the caller's own prior possession of the refresh token
            // bearer value (refresh_token) is the proof instead.
        }
    }

    Ok(client)
}

/// Validate a client for the `device_code` grant: registered in
/// `domain_id`, enabled, not deleted, and holding the `device_code`
/// grant type. Unlike [`authenticate_client`], no `client_secret` is
/// required: device-flow clients are overwhelmingly public/native
/// applications (ADR 0026 §7.C), matching `/device_authorization`'s own
/// posture. Shared by `/device_authorization` (grant creation) and the
/// `device_code` token arm (redemption); the token arm must run this
/// *before* `poll_device_code_grant`, which fetch-and-deletes an
/// `Authorized` grant, so a client that is not entitled to redeem cannot
/// burn the grant (the user can retry once the client is fixed).
pub(in crate::api::v4::oauth2) async fn validate_device_code_client(
    state: &ServiceState,
    domain_id: &str,
    client_id: &str,
) -> Result<OAuth2ClientResource, Oauth2TokenError> {
    let exec = ExecutionContext::internal(state);
    let client = state
        .provider
        .get_oauth2_client_provider()
        .get_by_client_id(&exec, client_id)
        .await
        .map_err(client_lookup_error)?;
    let Some(client) =
        client.filter(|c| c.domain_id == domain_id && c.enabled && c.deleted_at.is_none())
    else {
        return Err(Oauth2TokenError::invalid_client(
            "unknown or disabled client",
        ));
    };
    if !client.grant_types.contains(&GrantType::DeviceCode) {
        return Err(Oauth2TokenError::unauthorized_client(
            "client is not authorized to use the device_code grant",
        ));
    }
    Ok(client)
}

/// Best-effort cleanup when a grant fails *after* its refresh family was
/// minted (e.g. JWT signing error): the bearer is never delivered, so the
/// family must not linger against the per-user/client family caps. Failures
/// here are only logged -- the caller is already returning the original error.
pub(super) async fn discard_refresh_family(state: &ServiceState, family_id: Option<&str>) {
    use openstack_keystone_core_types::oauth2_session::RefreshTokenRevocationReason;
    let Some(family_id) = family_id else { return };
    if let Err(e) = state
        .provider
        .get_oauth2_session_provider()
        .revoke_refresh_token_family(
            state,
            family_id,
            RefreshTokenRevocationReason::IssuanceFailed,
        )
        .await
    {
        tracing::warn!(error = %e, family_id, "failed to discard undelivered refresh family");
    }
}

#[cfg(test)]
mod tests {
    #[tokio::test]
    async fn credentials_must_arrive_by_the_registered_method() {
        use super::*;
        use crate::api::v4::oauth2::token::test_fixtures::confidential_client;

        let basic: HeaderMap = [(header::AUTHORIZATION, "Basic Y2xpZW50OnM=".parse().unwrap())]
            .into_iter()
            .collect();
        let none = HeaderMap::new();
        let body = TokenForm {
            client_secret: Some("s3cr3t".into()),
            ..Default::default()
        };
        let empty = TokenForm::default();
        let client = |method: &str, secret: bool, base: &OAuth2ClientResource| {
            let mut client = base.clone();
            client.token_endpoint_auth_method = method.into();
            if !secret {
                client.client_secret_hash = None;
            }
            client
        };
        let base = confidential_client().await;
        for (method, secret, headers, form, ok) in [
            (CLIENT_SECRET_BASIC, true, &basic, &empty, true),
            (CLIENT_SECRET_BASIC, true, &none, &body, false),
            (CLIENT_SECRET_BASIC, true, &basic, &body, false),
            (CLIENT_SECRET_POST, true, &none, &body, true),
            (CLIENT_SECRET_POST, true, &basic, &empty, false),
            ("none", false, &none, &empty, true),
            ("none", false, &none, &body, false),
            ("none", false, &basic, &empty, false),
            // A record from before the method was validated.
            ("something_else", true, &basic, &empty, true),
            ("something_else", true, &none, &body, true),
        ] {
            let client = client(method, secret, &base);
            assert_eq!(
                check_token_endpoint_auth_method(&client, headers, form).is_ok(),
                ok,
                "{method} secret={secret}"
            );
        }
    }

    #[tokio::test]
    async fn test_openstack_account_is_refused_once_the_client_lost_it() {
        use crate::api::v4::oauth2::token::test_fixtures::confidential_client;

        let granted = ["openstack:api", "openstack:account"].map(String::from);
        let mut client = confidential_client().await;
        assert!(super::check_openstack_scopes_still_allowed(&client, &granted).is_err());
        client.allowed_scopes.push("openstack:account".into());
        assert!(super::check_openstack_scopes_still_allowed(&client, &granted).is_ok());
    }

    #[test]
    fn test_rate_limit_key_is_namespaced() {
        assert_eq!(
            super::rate_limit_key("on_behalf_of", "spiffe://x/ns/a"),
            "on_behalf_of:spiffe://x/ns/a"
        );
        assert_ne!(
            super::rate_limit_key("service_grant", "spiffe://x/ns/a"),
            super::rate_limit_key("on_behalf_of", "spiffe://x/ns/a")
        );
    }

    use axum::{http::StatusCode, response::IntoResponse};
    use openstack_keystone_core_types::oauth2_client::Oauth2ClientProviderError;

    use openstack_keystone_core::oauth2_client::MockOauth2ClientProvider;
    use openstack_keystone_core::provider::Provider;

    use super::*;
    use crate::api::v4::oauth2::token::test_fixtures::public_authz_code_client;
    use openstack_keystone_core::oauth2_client::service::{PRIVATE_KEY_JWT, TLS_CLIENT_AUTH};

    #[tokio::test]
    async fn authenticate_client_rejects_spiffe_auth_clients() {
        for method in [TLS_CLIENT_AUTH, PRIVATE_KEY_JWT] {
            let mut client = public_authz_code_client().await;
            client.token_endpoint_auth_method = method.into();
            let domain_id = client.domain_id.clone();
            let client_id = client.client_id.clone();
            let mut client_mock = MockOauth2ClientProvider::default();
            client_mock
                .expect_get_by_client_id()
                .returning(move |_, _| Ok(Some(client.clone())));
            let provider = Provider::mocked_builder().mock_oauth2_client(client_mock);
            let (state, _) = openstack_keystone_core::api::tests::get_mocked_state_with_audit(
                provider,
                true,
                openstack_keystone_config::Config::default(),
            )
            .await;
            let cfg = openstack_keystone_config::Oauth2Provider::default();

            let err = authenticate_client(&state, &cfg, &domain_id, &client_id, None)
                .await
                .unwrap_err();
            assert_eq!(err.into_response().status(), StatusCode::UNAUTHORIZED);
        }
    }

    #[test]
    fn raft_unavailable_maps_to_503_with_retry_after() {
        let response =
            client_lookup_error(Oauth2ClientProviderError::RaftNotAvailable).into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            response.headers().get(axum::http::header::RETRY_AFTER),
            Some(&axum::http::HeaderValue::from_static("5"))
        );
    }
}
