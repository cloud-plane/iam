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
//! External JWT subject-token exchange.

use axum::{
    Json,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use cadf::AssertionReplayAudit;
use dashmap::DashMap;
use jsonwebtoken::jwk::JwkSet;
use serde_json::Value;
use std::sync::{Arc, LazyLock};
use std::time::{Duration, Instant};

use openstack_keystone_config::Oauth2Provider;
use openstack_keystone_core::auth::ExecutionContext;
use openstack_keystone_core::oauth2_client::assertion_replay::AssertionReplayCache;
use openstack_keystone_core::oauth2_client::{
    SubjectTokenValidationProfile, TokenVerificationError, verify_subject_token_jwt,
};
use openstack_keystone_core::oauth2_metrics::OAUTH2_METRICS;
use openstack_keystone_core::single_use::{MAX_ID_LEN, SingleUseError};
use openstack_keystone_core_types::auth::{AuthenticationContext, AuthenticationError};
use openstack_keystone_core_types::federation::IdentityProvider;
use openstack_keystone_core_types::oauth2_client::{
    Confirmation, ExchangeChain, OAuth2ClientResource,
};

use crate::audit::{
    build_initiator_from_vsc, emit_assertion_exchange_event, emit_assertion_replay_event,
};
use crate::federation::api::oidc_utils;
use crate::keystone::ServiceState;

use super::exchange_request::ACCESS_TOKEN_TYPE;
use super::token_exchange::requested_audience;
use super::{Oauth2TokenError, TokenForm, TokenResponse};

#[allow(clippy::too_many_arguments)]
pub(super) async fn handle_external_assertion_exchange(
    state: &ServiceState,
    domain_id: &str,
    headers: &HeaderMap,
    correlation_id: &str,
    form: &TokenForm,
    client: &OAuth2ClientResource,
    subject_token: String,
    confirmation: Option<Confirmation>,
    scope: String,
    oauth2_cfg: &Oauth2Provider,
) -> Result<Response, Oauth2TokenError> {
    handle_external_assertion_exchange_with_replay(
        state,
        domain_id,
        headers,
        correlation_id,
        form,
        client,
        subject_token,
        confirmation,
        scope,
        oauth2_cfg,
        state.assertion_replay.as_ref(),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_external_assertion_exchange_with_replay(
    state: &ServiceState,
    domain_id: &str,
    headers: &HeaderMap,
    correlation_id: &str,
    form: &TokenForm,
    client: &OAuth2ClientResource,
    subject_token: String,
    confirmation: Option<Confirmation>,
    scope: String,
    oauth2_cfg: &Oauth2Provider,
    replay_protection: Option<&AssertionReplayCache>,
) -> Result<Response, Oauth2TokenError> {
    let unverified_issuer = oidc_utils::extract_issuer(&subject_token)
        .ok()
        .filter(|issuer| issuer.len() <= 2048)
        .ok_or_else(|| Oauth2TokenError::invalid_grant("subject_token is not a valid JWT"))?;
    let exec = ExecutionContext::internal(state);
    let idp = state
        .provider
        .get_federation_provider()
        .get_identity_provider_by_issuer(&exec, domain_id, &unverified_issuer)
        .await
        .map_err(|error| {
            tracing::error!(error = %error, "external assertion issuer lookup failed");
            Oauth2TokenError::internal("subject_token validation failed")
        })?
        .ok_or_else(|| Oauth2TokenError::invalid_grant("subject_token issuer is not trusted"))?;
    // Only after the issuer is known to be trusted: any other token is refused
    // for good, not as something to retry.
    let replay_protection = replay_protection.ok_or_else(|| {
        Oauth2TokenError::temporarily_unavailable(
            "external assertion replay protection is not available",
            60,
        )
    })?;
    let replay_store = replay_protection.store_name();

    let base = crate::api::v4::oauth2::well_known::base_url(state, headers).await;
    let token_endpoint_audience = format!("{base}/v4/oauth2/{domain_id}/token");
    let profile = SubjectTokenValidationProfile::external_assertion(
        std::slice::from_ref(&unverified_issuer),
        &token_endpoint_audience,
    );
    let verified_claims = verify_with_cached_jwks(&idp, &subject_token, &profile).await?;

    if verified_claims.get("cnf").is_some() {
        return Err(Oauth2TokenError::invalid_request(
            "a DPoP-bound subject_token cannot be exchanged",
        ));
    }

    let assertion_exp = verified_claims
        .get("exp")
        .and_then(Value::as_i64)
        .ok_or_else(|| Oauth2TokenError::invalid_grant("subject_token has no valid expiry"))?;
    let assertion_jti = verified_claims
        .get("jti")
        .and_then(Value::as_str)
        .filter(|jti| !jti.is_empty() && jti.len() <= MAX_ID_LEN)
        .ok_or_else(|| Oauth2TokenError::invalid_grant("subject_token has no valid jti"))?;
    if assertion_exp <= chrono::Utc::now().timestamp() {
        return Err(Oauth2TokenError::invalid_grant("subject_token has expired"));
    }

    let subject = verified_claims
        .get("sub")
        .and_then(Value::as_str)
        .ok_or_else(|| Oauth2TokenError::invalid_grant("subject_token has no valid subject"))?;
    let flattened = crate::federation::api::common::flatten_federation_claims(&verified_claims)
        .map_err(|error| {
            tracing::warn!(error = %error, "external assertion claims could not be mapped");
            Oauth2TokenError::invalid_grant("subject_token claims could not be mapped")
        })?;
    let prepared = openstack_keystone_core::oauth2_client::prepare_external_assertion_context(
        state,
        domain_id,
        &unverified_issuer,
        subject,
        flattened,
    )
    .await
    .map_err(map_mapping_error)?;

    let audience = requested_audience(state, &form.audience).await?;
    let now = chrono::Utc::now().timestamp();
    if assertion_exp <= now {
        return Err(Oauth2TokenError::invalid_grant("subject_token has expired"));
    }
    if let Err(error) = replay_protection
        .check_and_insert(
            domain_id,
            &unverified_issuer,
            assertion_jti,
            assertion_exp,
            now,
        )
        .await
    {
        if matches!(error, SingleUseError::Replayed) {
            OAUTH2_METRICS.record_assertion_replay(replay_store);
            tracing::warn!(
                domain_id,
                store = replay_store,
                "external assertion replay detected"
            );
            emit_assertion_replay_event(
                &state.audit_dispatcher,
                correlation_id,
                &client.client_id,
                AssertionReplayAudit::new(
                    domain_id,
                    &unverified_issuer,
                    assertion_jti,
                    replay_store,
                )
                .with_subject(subject),
            );
        }
        return Err(map_replay_protection_error(error, replay_store));
    }
    let (vsc, ruleset_version) =
        openstack_keystone_core::oauth2_client::hydrate_external_assertion_context(state, prepared)
            .await
            .map_err(map_mapping_error)?;

    let AuthenticationContext::Mapping(mapping) = vsc.inner().authentication_context() else {
        return Err(Oauth2TokenError::internal(
            "subject_token validation failed",
        ));
    };
    let matched_rule_name = mapping.matched_rule_name.clone();
    let issuer = format!("{base}/v4/oauth2/{domain_id}");
    let now = chrono::Utc::now().timestamp();
    let access_lifetime = i64::from(oauth2_cfg.access_token_lifetime_minutes) * 60;
    let jti = uuid::Uuid::new_v4().to_string();
    let mut claims = openstack_keystone_core::oauth2_client::build_external_assertion_claims(
        client,
        &vsc,
        &issuer,
        jti,
        ruleset_version,
        now,
        now + access_lifetime,
        assertion_exp,
        audience,
        ExchangeChain::ExternalAssertion {
            identity_provider_id: idp.id.clone(),
            issuer: unverified_issuer.clone(),
            subject: subject.to_string(),
            assertion_jti: assertion_jti.to_string(),
            matched_rule_name,
        },
    )
    .map_err(|error| {
        tracing::warn!(error = %error, "external assertion token claims could not be built");
        Oauth2TokenError::invalid_grant("subject_token does not permit token issuance")
    })?;
    let token_type = super::dpop::token_type(confirmation.as_ref());
    claims.cnf = confirmation;
    let access_token = super::common::sign_jwt(state, domain_id, &claims).await?;

    emit_assertion_exchange_event(
        &state.audit_dispatcher,
        correlation_id,
        &client.client_id,
        build_initiator_from_vsc(&vsc),
        AssertionReplayAudit::new(domain_id, &unverified_issuer, assertion_jti, replay_store)
            .with_subject(subject),
    );

    let response = TokenResponse {
        issued_token_type: Some(ACCESS_TOKEN_TYPE),
        access_token,
        token_type,
        expires_in: claims.exp - now,
        scope,
        id_token: None,
        refresh_token: None,
    };
    Ok((StatusCode::OK, Json(response)).into_response())
}

/// Time a fetched key set is served without contacting the IdP.
const JWKS_CACHE_TTL: Duration = Duration::from_secs(300);
/// Time an expired key set may still be served when the IdP is unreachable.
///
/// This bounds how long a key the IdP has withdrawn (for example after a
/// compromise) can stay trusted while the IdP is unreachable. With a
/// reachable IdP the window is [`JWKS_CACHE_TTL`].
const JWKS_STALE_GRACE: Duration = Duration::from_secs(900);
/// Minimum time between fetch attempts (successful or not) for one key set,
/// so bad tokens or an unreachable IdP cannot drive outbound requests.
const JWKS_REFRESH_COOLDOWN: Duration = Duration::from_secs(30);
/// Upper bound of cached key sets.
const JWKS_CACHE_MAX_ENTRIES: usize = 256;

struct CachedJwks {
    jwks: Arc<JwkSet>,
    /// Last successful fetch.
    fetched_at: Instant,
    /// Last fetch attempt, successful or not.
    attempted_at: Instant,
}

/// Per-process cache of IdP key sets for external assertion exchange.
static JWKS_CACHE: LazyLock<DashMap<String, CachedJwks>> = LazyLock::new(DashMap::new);

/// Per-key locks that coalesce concurrent fetches of one key set.
static JWKS_FETCH_LOCKS: LazyLock<DashMap<String, Arc<tokio::sync::Mutex<()>>>> =
    LazyLock::new(DashMap::new);

fn jwks_cache_key(idp: &IdentityProvider) -> String {
    format!(
        "{}\n{}\n{}",
        idp.id,
        idp.jwks_url.as_deref().unwrap_or_default(),
        idp.oidc_discovery_url.as_deref().unwrap_or_default()
    )
}

/// Make room for inserting `key`: nothing to do when it replaces an entry;
/// otherwise drop entries past the stale grace first, then the oldest one.
fn jwks_cache_make_room(cache: &DashMap<String, CachedJwks>, key: &str, now: Instant) {
    if cache.contains_key(key) || cache.len() < JWKS_CACHE_MAX_ENTRIES {
        return;
    }
    cache.retain(|_, entry| now.saturating_duration_since(entry.fetched_at) < JWKS_STALE_GRACE);
    if cache.len() < JWKS_CACHE_MAX_ENTRIES {
        return;
    }
    let oldest = cache
        .iter()
        .min_by_key(|entry| entry.value().fetched_at)
        .map(|entry| entry.key().clone());
    if let Some(key) = oldest {
        cache.remove(&key);
    }
}

/// Cached key set with the ages of its last fetch and last attempt.
fn jwks_cache_lookup(key: &str) -> Option<(Arc<JwkSet>, Duration, Duration)> {
    JWKS_CACHE.get(key).map(|entry| {
        (
            entry.jwks.clone(),
            entry.fetched_at.elapsed(),
            entry.attempted_at.elapsed(),
        )
    })
}

/// Whether a cached key set can be served without fetching.
fn jwks_usable(fetched_age: Duration, attempt_age: Duration, force_refresh: bool) -> bool {
    if fetched_age >= JWKS_STALE_GRACE {
        return false;
    }
    if force_refresh {
        attempt_age < JWKS_REFRESH_COOLDOWN
    } else {
        fetched_age < JWKS_CACHE_TTL || attempt_age < JWKS_REFRESH_COOLDOWN
    }
}

/// Key set of the identity provider, served from the cache when fresh.
///
/// Returns the key set and whether it came from the cache. Fetches are
/// coalesced per key set and rate limited by [`JWKS_REFRESH_COOLDOWN`] after
/// every attempt, failed ones included. A fetch that fails while a stale
/// entry is still within the grace period is served from the cache.
async fn cached_identity_provider_jwks(
    idp: &IdentityProvider,
    force_refresh: bool,
) -> Result<(Arc<JwkSet>, bool), Oauth2TokenError> {
    let key = jwks_cache_key(idp);
    if let Some((jwks, fetched_age, attempt_age)) = jwks_cache_lookup(&key)
        && jwks_usable(fetched_age, attempt_age, force_refresh)
    {
        return Ok((jwks, true));
    }

    let lock = JWKS_FETCH_LOCKS
        .entry(key.clone())
        .or_default()
        .value()
        .clone();
    let _guard = lock.lock().await;

    // Another request may have fetched while this one waited for the lock.
    let cached = jwks_cache_lookup(&key);
    if let Some((jwks, fetched_age, attempt_age)) = &cached
        && jwks_usable(*fetched_age, *attempt_age, force_refresh)
    {
        return Ok((jwks.clone(), true));
    }

    match fetch_identity_provider_jwks(idp).await {
        Ok(jwks) => {
            let jwks = Arc::new(jwks);
            let now = Instant::now();
            jwks_cache_make_room(&JWKS_CACHE, &key, now);
            JWKS_CACHE.insert(
                key,
                CachedJwks {
                    jwks: jwks.clone(),
                    fetched_at: now,
                    attempted_at: now,
                },
            );
            Ok((jwks, false))
        }
        Err(error) => {
            if let Some(mut entry) = JWKS_CACHE.get_mut(&key) {
                entry.attempted_at = Instant::now();
            }
            match cached {
                Some((jwks, fetched_age, _)) if fetched_age < JWKS_STALE_GRACE => {
                    tracing::warn!(
                        identity_provider_id = %idp.id,
                        "serving stale external assertion key set after refresh failure"
                    );
                    Ok((jwks, true))
                }
                _ => Err(error),
            }
        }
    }
}

/// Whether a verification failure may be caused by stale cached keys: the
/// token names a key the cached set lacks, or its signature does not match.
fn is_key_error(error: &TokenVerificationError) -> bool {
    match error {
        TokenVerificationError::UnknownKeyId(_) => true,
        TokenVerificationError::Malformed(inner) => matches!(
            inner.kind(),
            jsonwebtoken::errors::ErrorKind::InvalidSignature
        ),
        _ => false,
    }
}

/// Verify the assertion against the cached key set; on a key error retry once
/// with a refreshed set, since the IdP may have rotated its keys.
async fn verify_with_cached_jwks(
    idp: &IdentityProvider,
    subject_token: &str,
    profile: &SubjectTokenValidationProfile,
) -> Result<Value, Oauth2TokenError> {
    let (jwks, _) = cached_identity_provider_jwks(idp, false).await?;
    let mut result = verify_subject_token_jwt::<Value>(subject_token, &jwks, profile);
    if result.as_ref().is_err_and(is_key_error) {
        let (fresh, _) = cached_identity_provider_jwks(idp, true).await?;
        if !Arc::ptr_eq(&jwks, &fresh) {
            result = verify_subject_token_jwt::<Value>(subject_token, &fresh, profile);
        }
    }
    result.map_err(|error| {
        tracing::warn!(error = %error, "external assertion rejected");
        Oauth2TokenError::invalid_grant("subject_token is invalid, expired, or has invalid claims")
    })
}

async fn fetch_identity_provider_jwks(
    idp: &IdentityProvider,
) -> Result<jsonwebtoken::jwk::JwkSet, Oauth2TokenError> {
    let client = oidc_utils::build_http_client().map_err(|error| {
        tracing::error!(error = %error, "external assertion HTTP client creation failed");
        Oauth2TokenError::internal("subject_token validation failed")
    })?;
    let jwks_uri = if let Some(jwks_url) = idp.jwks_url.as_deref() {
        jwks_url.to_string()
    } else if let Some(discovery_url) = idp.oidc_discovery_url.as_deref() {
        oidc_utils::discover_jwks(discovery_url, &client)
            .await
            .map_err(|error| {
                tracing::error!(error = %error, "external assertion discovery failed");
                Oauth2TokenError::internal("subject_token validation failed")
            })?
    } else {
        tracing::error!(
            identity_provider_id = %idp.id,
            has_static_keys = idp.jwt_validation_pubkeys.as_ref().is_some_and(|keys| !keys.is_empty()),
            "identity provider has no usable JWKS configuration"
        );
        return Err(Oauth2TokenError::internal(
            "identity provider has no usable JWKS configuration",
        ));
    };
    oidc_utils::fetch_jwks(&jwks_uri, &client)
        .await
        .map_err(|error| {
            tracing::error!(error = %error, "external assertion JWKS fetch failed");
            Oauth2TokenError::internal("subject_token validation failed")
        })
}

fn map_replay_protection_error(error: SingleUseError, store: &'static str) -> Oauth2TokenError {
    match error {
        SingleUseError::Replayed => Oauth2TokenError::invalid_grant("subject_token is invalid"),
        SingleUseError::Capacity => {
            OAUTH2_METRICS.record_assertion_replay_store_error(store, "capacity");
            tracing::warn!(store, "external assertion replay store capacity reached");
            Oauth2TokenError::temporarily_unavailable(
                "external assertion replay protection is unavailable",
                60,
            )
        }
        SingleUseError::Unavailable(error) => {
            OAUTH2_METRICS.record_assertion_replay_store_error(store, "unavailable");
            tracing::warn!(store, error = %error, "external assertion replay store unavailable");
            Oauth2TokenError::temporarily_unavailable(
                "external assertion replay protection is unavailable",
                60,
            )
        }
        SingleUseError::InvalidLifetime
        | SingleUseError::EmptyId
        | SingleUseError::MalformedScope => {
            tracing::error!(error = %error, "invalid external assertion replay record");
            Oauth2TokenError::invalid_grant("subject_token is invalid")
        }
    }
}

fn map_mapping_error(error: AuthenticationError) -> Oauth2TokenError {
    tracing::warn!(error = %error, "external assertion mapping rejected");
    match error {
        AuthenticationError::Unauthorized
        | AuthenticationError::NoAuthorizationsFound
        | AuthenticationError::MultipleScopesForbidden
        | AuthenticationError::UserDisabled(_)
        | AuthenticationError::UserDomainDisabled
        | AuthenticationError::DomainDisabled(_)
        | AuthenticationError::ProjectDisabled(_) => {
            Oauth2TokenError::invalid_grant("subject_token claims could not be mapped")
        }
        AuthenticationError::Provider { .. }
        | AuthenticationError::StructBuilder { .. }
        | AuthenticationError::RoleConversionFailed => {
            Oauth2TokenError::internal("subject_token mapping failed")
        }
        _ => Oauth2TokenError::invalid_grant("subject_token claims could not be mapped"),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use std::sync::Arc;

    use httpmock::prelude::*;
    use serde_json::json;

    use openstack_keystone_core::oauth2_client::assertion_replay::AssertionReplayLimits;
    use openstack_keystone_core::single_use::SingleUseStore;
    use openstack_keystone_core_types::mapping::resolution::IdentitySource;
    use openstack_keystone_core_types::{
        federation::IdentityProvider,
        oauth2_client::{GrantType, OAuth2ClientResource},
    };
    use tower::ServiceExt;

    use super::*;
    use crate::api::v4::oauth2::token::test_fixtures::{
        confidential_client, json_body, jwt_claims, matching_ruleset, member_role_store,
        ok_key_mock, request, successful_auth_result,
    };
    use crate::federation::MockFederationProvider;
    use crate::federation::api::oidc_utils::fixtures::{TEST_KID, make_jwt, rsa_jwk};
    use crate::mapping::MockMappingProvider;
    use crate::oauth2_client::MockOauth2ClientProvider;
    use crate::provider::{Provider, ProviderBuilder};
    use crate::resource::MockResourceProvider;

    pub(crate) const EXTERNAL_ISSUER: &str = "https://issuer.example";

    fn test_replay_cache() -> AssertionReplayCache {
        AssertionReplayCache::local(AssertionReplayLimits {
            max_per_issuer: 10,
            max_per_domain: 10,
            max_total: 10,
        })
    }

    struct UnavailableStore;

    #[async_trait::async_trait]
    impl SingleUseStore for UnavailableStore {
        async fn consume(
            &self,
            _scope: &str,
            _id: &str,
            _expires: i64,
            _now: i64,
        ) -> Result<(), SingleUseError> {
            Err(SingleUseError::Unavailable(Box::new(
                std::io::Error::other("test backend failure"),
            )))
        }

        async fn cleanup(&self, _now: i64) -> Result<(), SingleUseError> {
            Ok(())
        }
    }

    async fn test_state(
        issuer: &str,
        idp: Option<IdentityProvider>,
        configure_mapping: bool,
        allow_local: bool,
        expected_authentications: usize,
    ) -> crate::keystone::ServiceState {
        let client = OAuth2ClientResource {
            grant_types: vec![GrantType::TokenExchange],
            ..confidential_client().await
        };
        let provider = test_provider(
            issuer,
            idp,
            configure_mapping,
            expected_authentications,
            client,
            openstack_keystone_config::DpopMode::Disabled,
        )
        .await;
        let mut config = openstack_keystone_config::Config::default();
        config.oauth2.allow_host_header_issuer = true;
        config.oauth2.allow_per_node_external_assertion_replay = allow_local;
        openstack_keystone_core::api::tests::get_mocked_state_with_config(
            provider, true, None, config,
        )
        .await
    }

    /// The providers of an external assertion exchange.
    pub(crate) async fn test_provider(
        issuer: &str,
        idp: Option<IdentityProvider>,
        configure_mapping: bool,
        expected_authentications: usize,
        client: OAuth2ClientResource,
        dpop_mode: openstack_keystone_config::DpopMode,
    ) -> ProviderBuilder {
        let expected_issuer = issuer.to_string();
        let mut federation = MockFederationProvider::default();
        federation
            .expect_get_identity_provider_by_issuer()
            .returning(move |_, domain_id, requested_issuer| {
                assert_eq!(domain_id, "domain-1");
                assert_eq!(requested_issuer, expected_issuer);
                Ok(idp.clone())
            });

        let mut mapping = MockMappingProvider::default();
        if configure_mapping {
            let source = IdentitySource::TokenExchange {
                issuer: issuer.to_string(),
            };
            let ruleset_source = source.clone();
            let mut ruleset = matching_ruleset();
            ruleset.source = source.clone();
            mapping.expect_get_ruleset_by_source().returning(
                move |_, domain_id, requested_source| {
                    assert_eq!(domain_id, "domain-1");
                    assert_eq!(requested_source, &ruleset_source);
                    Ok(Some(ruleset.clone()))
                },
            );
            let expected_source = source.clone();
            let expected_issuer = issuer.to_string();
            mapping
                .expect_authenticate_by_mapping_with_ruleset()
                .times(expected_authentications)
                .returning(move |_, request, ruleset| {
                    assert_eq!(request.domain_id.as_deref(), Some("domain-1"));
                    assert_eq!(request.source, expected_source);
                    assert_eq!(request.unique_workload_id, "external-user");
                    assert_eq!(ruleset.ruleset_version, 7);
                    assert!(request.claims["iss"].contains(&expected_issuer));
                    assert!(request.claims["sub"].contains(&"external-user".to_string()));
                    assert!(request.claims["aud"].contains(&assertion_audience()));
                    assert!(request.claims["jti"].contains(&"assertion-1".to_string()));
                    Ok(successful_auth_result())
                });
        } else {
            mapping
                .expect_get_ruleset_by_source()
                .returning(|_, _, _| Ok(None));
        }

        let mut resource = MockResourceProvider::default();
        resource.expect_get_domain_ref().returning(|_, _| {
            Ok(Some(openstack_keystone_core_types::resource::DomainRef {
                id: "domain-1".to_string(),
                name: "domain-1".to_string(),
                enabled: true,
            }))
        });

        let mut clients = MockOauth2ClientProvider::default();
        clients
            .expect_get_by_client_id()
            .returning(move |_, _| Ok(Some(client.clone())));
        clients
            .expect_effective_dpop_mode()
            .returning(move |_, _, _| Ok(dpop_mode));
        Provider::mocked_builder()
            .mock_role(member_role_store())
            .mock_federation(federation)
            .mock_mapping(mapping)
            .mock_resource(resource)
            .mock_oauth2_client(clients)
            .mock_oauth2_key(ok_key_mock())
    }

    pub(crate) fn test_idp(issuer: &str, jwks_url: &str) -> IdentityProvider {
        IdentityProvider {
            id: "idp-1".to_string(),
            enabled: true,
            bound_issuer: Some(issuer.to_string()),
            jwks_url: Some(jwks_url.to_string()),
            ..Default::default()
        }
    }

    async fn exchange(
        state: &crate::keystone::ServiceState,
        subject_token: String,
        replay_protection: &AssertionReplayCache,
    ) -> Result<Response, Oauth2TokenError> {
        let client: OAuth2ClientResource = confidential_client().await;
        handle_external_assertion_exchange_with_replay(
            state,
            "domain-1",
            &HeaderMap::new(),
            "test-correlation",
            &TokenForm::default(),
            &client,
            subject_token,
            None,
            "openstack:api".to_string(),
            &Oauth2Provider {
                access_token_lifetime_minutes: 1,
                ..Default::default()
            },
            Some(replay_protection),
        )
        .await
    }

    async fn production_exchange(
        state: &crate::keystone::ServiceState,
        subject_token: String,
    ) -> Result<Response, Oauth2TokenError> {
        let client: OAuth2ClientResource = confidential_client().await;
        handle_external_assertion_exchange(
            state,
            "domain-1",
            &HeaderMap::new(),
            "test-correlation",
            &TokenForm::default(),
            &client,
            subject_token,
            None,
            "openstack:api".to_string(),
            &Oauth2Provider {
                access_token_lifetime_minutes: 1,
                ..Default::default()
            },
        )
        .await
    }

    pub(crate) async fn jwks_server() -> (MockServer, String) {
        let server = MockServer::start_async().await;
        let jwks = json!({"keys": [rsa_jwk(TEST_KID)]});
        server
            .mock_async(|when, then| {
                when.method(GET).path("/jwks");
                then.status(200)
                    .header("content-type", "application/json")
                    .json_body(jwks);
            })
            .await;
        let url = format!("{}/jwks", server.base_url());
        (server, url)
    }

    pub(crate) fn assertion_token(
        issuer: &str,
        audience: &str,
        jti: &str,
        kid: &str,
    ) -> (String, i64) {
        let exp = chrono::Utc::now().timestamp() + 45;
        let claims = json!({
            "iss": issuer,
            "sub": "external-user",
            "aud": audience,
            "exp": exp,
            "jti": jti,
        });
        (make_jwt(&claims, Some(kid)), exp)
    }

    pub(crate) fn assertion_audience() -> String {
        "http://localhost/v4/oauth2/domain-1/token".to_string()
    }

    #[tokio::test]
    async fn production_handler_fails_closed_before_mapping_without_replay_cache() {
        let (_server, jwks_url) = jwks_server().await;
        let idp = test_idp(EXTERNAL_ISSUER, &jwks_url);
        let state = test_state(EXTERNAL_ISSUER, Some(idp), false, false, 0).await;
        let (token, _) = assertion_token(
            EXTERNAL_ISSUER,
            &assertion_audience(),
            "assertion-1",
            TEST_KID,
        );

        let Err(error) = production_exchange(&state, token).await else {
            panic!("production exchange must fail closed without replay protection");
        };
        assert_eq!(error.error_code(), "temporarily_unavailable");
        assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn untrusted_issuer_is_invalid_grant_without_replay_cache() {
        let state = test_state(EXTERNAL_ISSUER, None, false, false, 0).await;
        let (token, _) = assertion_token(
            EXTERNAL_ISSUER,
            &assertion_audience(),
            "assertion-1",
            TEST_KID,
        );

        let Err(error) = production_exchange(&state, token).await else {
            panic!("an untrusted issuer must be rejected");
        };
        assert_eq!(error.error_code(), "invalid_grant");
    }

    #[tokio::test]
    async fn malformed_subject_token_is_invalid_grant_without_replay_cache() {
        let state = test_state(EXTERNAL_ISSUER, None, false, false, 0).await;

        let Err(error) = production_exchange(&state, "not-a-jwt".to_string()).await else {
            panic!("malformed subject tokens must be rejected");
        };
        assert_eq!(error.error_code(), "invalid_grant");
        assert_eq!(error.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn external_exchange_verifies_maps_mints_claims_and_rejects_replay() {
        let (_server, jwks_url) = jwks_server().await;
        let idp = test_idp(EXTERNAL_ISSUER, &jwks_url);
        let state = test_state(EXTERNAL_ISSUER, Some(idp), true, true, 1).await;
        let (token, assertion_exp) = assertion_token(
            EXTERNAL_ISSUER,
            &assertion_audience(),
            "assertion-1",
            TEST_KID,
        );
        let form_body = format!(
            "grant_type=urn:ietf:params:oauth:grant-type:token-exchange&client_id=client-1&client_secret=s3cr3t&subject_token={token}&subject_token_type=urn:ietf:params:oauth:token-type:jwt"
        );
        let mut api = crate::api::v4::oauth2::openapi_router().with_state(state);
        let response = api.as_service().oneshot(request(&form_body)).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = json_body(response).await;
        let Some(access_token) = body["access_token"].as_str() else {
            panic!("response contains an access token");
        };
        let claims = jwt_claims(access_token);
        assert_eq!(claims["iss"], "http://localhost/v4/oauth2/domain-1");
        assert_eq!(claims["sub"], "shadow-1");
        assert_eq!(claims["aud"], "openstack-apis");
        assert_eq!(claims["exp"].as_i64(), Some(assertion_exp));
        assert_eq!(claims["keystone_ruleset_version"], 7);
        assert_eq!(claims["amr"][0], "external_jwt");
        assert_eq!(claims["user_id"], "shadow-1");
        assert_eq!(claims["roles"][0], "member");

        let response = api.as_service().oneshot(request(&form_body)).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(json_body(response).await["error"], "invalid_grant");
    }

    #[tokio::test]
    async fn concurrent_exchange_consumes_assertion_only_once() {
        let (_server, jwks_url) = jwks_server().await;
        let idp = test_idp(EXTERNAL_ISSUER, &jwks_url);
        let state = test_state(EXTERNAL_ISSUER, Some(idp), true, true, 1).await;
        let (token, _) = assertion_token(
            EXTERNAL_ISSUER,
            &assertion_audience(),
            "assertion-1",
            TEST_KID,
        );
        let (first, second) = tokio::join!(
            production_exchange(&state, token.clone()),
            production_exchange(&state, token),
        );
        assert!(matches!(
            (&first, &second),
            (Ok(_), Err(_)) | (Err(_), Ok(_))
        ));
        let error = if let Err(error) = first {
            error
        } else {
            second.unwrap_err()
        };
        assert_eq!(error.error_code(), "invalid_grant");
    }

    #[tokio::test]
    async fn external_exchange_rejects_untrusted_issuer_before_mapping() {
        let untrusted_issuer = "https://untrusted.example";
        let state = test_state(untrusted_issuer, None, false, false, 0).await;
        let (token, _) = assertion_token(
            untrusted_issuer,
            &assertion_audience(),
            "assertion-untrusted",
            TEST_KID,
        );

        let Err(error) = exchange(&state, token, &test_replay_cache()).await else {
            panic!("untrusted issuer should be rejected");
        };
        assert_eq!(error.error_code(), "invalid_grant");
        assert_eq!(error.status(), StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn external_exchange_rejects_oversized_issuer_before_lookup() {
        let state = test_state("unused", None, false, false, 0).await;
        let (token, _) = assertion_token(
            &"a".repeat(2049),
            &assertion_audience(),
            "assertion-1",
            TEST_KID,
        );

        let Err(error) = exchange(&state, token, &test_replay_cache()).await else {
            panic!("oversized issuer should be rejected");
        };
        assert_eq!(error.error_code(), "invalid_grant");
    }

    #[tokio::test]
    async fn external_exchange_rejects_bound_subject_before_mapping() {
        let (_server, jwks_url) = jwks_server().await;
        let idp = test_idp(EXTERNAL_ISSUER, &jwks_url);
        let state = test_state(EXTERNAL_ISSUER, Some(idp), false, false, 0).await;
        let claims = json!({
            "iss": EXTERNAL_ISSUER,
            "sub": "external-user",
            "aud": assertion_audience(),
            "exp": chrono::Utc::now().timestamp() + 45,
            "jti": "bound",
            "cnf": {"jkt": "proof-key"},
        });
        let token = make_jwt(&claims, Some(TEST_KID));

        let Err(error) = exchange(&state, token, &test_replay_cache()).await else {
            panic!("bound subject should be rejected");
        };
        assert_eq!(error.error_code(), "invalid_request");
    }

    #[tokio::test]
    async fn external_exchange_rejects_bad_signatures_audiences_and_expired_tokens() {
        let (_server, jwks_url) = jwks_server().await;
        let idp = test_idp(EXTERNAL_ISSUER, &jwks_url);
        let state = test_state(EXTERNAL_ISSUER, Some(idp), false, false, 0).await;

        let (wrong_audience, _) = assertion_token(
            EXTERNAL_ISSUER,
            "https://other.example/token",
            "wrong-audience",
            TEST_KID,
        );
        let expired_claims = json!({
            "iss": EXTERNAL_ISSUER,
            "sub": "external-user",
            "aud": assertion_audience(),
            "exp": chrono::Utc::now().timestamp() - 120,
            "jti": "expired",
        });
        let expired = make_jwt(&expired_claims, Some(TEST_KID));
        let mut bad_signature = assertion_token(
            EXTERNAL_ISSUER,
            &assertion_audience(),
            "bad-signature",
            TEST_KID,
        )
        .0;
        let Some(signature_start) = bad_signature.rfind('.').map(|dot| dot + 1) else {
            panic!("generated JWT has a signature segment");
        };
        let replacement = if bad_signature.as_bytes()[signature_start] == b'A' {
            "B"
        } else {
            "A"
        };
        bad_signature.replace_range(signature_start..signature_start + 1, replacement);
        for token in [bad_signature, wrong_audience, expired] {
            let Err(error) = exchange(&state, token, &test_replay_cache()).await else {
                panic!("invalid assertion should be rejected");
            };
            assert_eq!(error.error_code(), "invalid_grant");
            assert_eq!(error.status(), StatusCode::BAD_REQUEST);
        }
    }

    #[tokio::test]
    async fn unmatched_assertion_does_not_consume_a_replay_entry() {
        let (_server, jwks_url) = jwks_server().await;
        let idp = test_idp(EXTERNAL_ISSUER, &jwks_url);
        let state = test_state(EXTERNAL_ISSUER, Some(idp), false, false, 0).await;
        let cache = test_replay_cache();
        let (token, exp) = assertion_token(
            EXTERNAL_ISSUER,
            &assertion_audience(),
            "assertion-1",
            TEST_KID,
        );
        let error = exchange(&state, token, &cache).await.unwrap_err();
        assert_eq!(error.error_code(), "invalid_grant");
        assert!(
            cache
                .check_and_insert(
                    "domain-1",
                    EXTERNAL_ISSUER,
                    "assertion-1",
                    exp,
                    chrono::Utc::now().timestamp(),
                )
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn local_mapping_is_rejected_before_hydration_or_replay_consumption() {
        let (_server, jwks_url) = jwks_server().await;
        let idp = test_idp(EXTERNAL_ISSUER, &jwks_url);
        let mut federation = MockFederationProvider::default();
        federation
            .expect_get_identity_provider_by_issuer()
            .returning(move |_, _, _| Ok(Some(idp.clone())));
        let mut ruleset = matching_ruleset();
        ruleset.source = IdentitySource::TokenExchange {
            issuer: EXTERNAL_ISSUER.to_string(),
        };
        ruleset.rules[0].identity.identity_mode =
            Some(openstack_keystone_core_types::mapping::rule::IdentityMode::Local);
        let mut mapping = MockMappingProvider::default();
        mapping
            .expect_get_ruleset_by_source()
            .returning(move |_, _, _| Ok(Some(ruleset.clone())));
        mapping
            .expect_authenticate_by_mapping_with_ruleset()
            .times(0);
        let state = openstack_keystone_core::api::tests::get_mocked_state(
            Provider::mocked_builder()
                .mock_federation(federation)
                .mock_mapping(mapping),
            true,
            None,
        )
        .await;
        let cache = test_replay_cache();
        let (token, exp) = assertion_token(
            EXTERNAL_ISSUER,
            &assertion_audience(),
            "assertion-1",
            TEST_KID,
        );
        let Err(error) = exchange(&state, token, &cache).await else {
            panic!("system-scoped mappings must be rejected");
        };
        assert_eq!(error.error_code(), "invalid_grant");
        assert!(
            cache
                .check_and_insert(
                    "domain-1",
                    EXTERNAL_ISSUER,
                    "assertion-1",
                    exp,
                    chrono::Utc::now().timestamp(),
                )
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn foreign_mapping_scope_is_rejected_without_consuming_replay() {
        let (_server, jwks_url) = jwks_server().await;
        let idp = test_idp(EXTERNAL_ISSUER, &jwks_url);
        let mut federation = MockFederationProvider::default();
        federation
            .expect_get_identity_provider_by_issuer()
            .returning(move |_, _, _| Ok(Some(idp.clone())));
        let mut ruleset = matching_ruleset();
        ruleset.source = IdentitySource::TokenExchange {
            issuer: EXTERNAL_ISSUER.to_string(),
        };
        let openstack_keystone_core_types::mapping::authorization::Authorization::Domain {
            domain_id,
            ..
        } = &mut ruleset.rules[0].authorizations[0]
        else {
            panic!("fixture must use domain scope");
        };
        *domain_id = "other-domain".to_string();
        let mut mapping = MockMappingProvider::default();
        mapping
            .expect_get_ruleset_by_source()
            .returning(move |_, _, _| Ok(Some(ruleset.clone())));
        let mut resource = MockResourceProvider::default();
        resource.expect_get_domain_ref().returning(|_, domain_id| {
            Ok(Some(openstack_keystone_core_types::resource::DomainRef {
                id: domain_id.to_string(),
                name: domain_id.to_string(),
                enabled: true,
            }))
        });
        let state = openstack_keystone_core::api::tests::get_mocked_state(
            Provider::mocked_builder()
                .mock_federation(federation)
                .mock_mapping(mapping)
                .mock_resource(resource),
            true,
            None,
        )
        .await;
        let cache = test_replay_cache();
        let (token, exp) = assertion_token(
            EXTERNAL_ISSUER,
            &assertion_audience(),
            "assertion-1",
            TEST_KID,
        );
        let Err(error) = exchange(&state, token, &cache).await else {
            panic!("system-scoped mappings must be rejected");
        };
        assert_eq!(error.error_code(), "invalid_grant");
        assert!(
            cache
                .check_and_insert(
                    "domain-1",
                    EXTERNAL_ISSUER,
                    "assertion-1",
                    exp,
                    chrono::Utc::now().timestamp(),
                )
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn system_mapping_scope_is_rejected() {
        let (_server, jwks_url) = jwks_server().await;
        let idp = test_idp(EXTERNAL_ISSUER, &jwks_url);
        let mut federation = MockFederationProvider::default();
        federation
            .expect_get_identity_provider_by_issuer()
            .returning(move |_, _, _| Ok(Some(idp.clone())));
        let mut ruleset = matching_ruleset();
        ruleset.source = IdentitySource::TokenExchange {
            issuer: EXTERNAL_ISSUER.to_string(),
        };
        ruleset.rules[0].identity.is_system = true;
        let roles = match &ruleset.rules[0].authorizations[0] {
            openstack_keystone_core_types::mapping::authorization::Authorization::Domain {
                roles,
                ..
            } => roles.clone(),
            _ => panic!("fixture must use domain scope"),
        };
        ruleset.rules[0].authorizations[0] =
            openstack_keystone_core_types::mapping::authorization::Authorization::System {
                system_id: "all".to_string(),
                roles,
            };
        let mut mapping = MockMappingProvider::default();
        mapping
            .expect_get_ruleset_by_source()
            .returning(move |_, _, _| Ok(Some(ruleset.clone())));
        let state = openstack_keystone_core::api::tests::get_mocked_state(
            Provider::mocked_builder()
                .mock_federation(federation)
                .mock_mapping(mapping),
            true,
            None,
        )
        .await;
        let cache = test_replay_cache();
        let (token, exp) = assertion_token(
            EXTERNAL_ISSUER,
            &assertion_audience(),
            "assertion-1",
            TEST_KID,
        );

        let error = exchange(&state, token, &cache).await.unwrap_err();
        assert_eq!(error.error_code(), "invalid_grant");
        assert!(
            cache
                .check_and_insert(
                    "domain-1",
                    EXTERNAL_ISSUER,
                    "assertion-1",
                    exp,
                    chrono::Utc::now().timestamp(),
                )
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn full_replay_cache_rejects_before_identity_hydration() {
        let (_server, jwks_url) = jwks_server().await;
        let idp = test_idp(EXTERNAL_ISSUER, &jwks_url);
        let state = test_state(EXTERNAL_ISSUER, Some(idp), true, false, 0).await;
        let cache = AssertionReplayCache::local(AssertionReplayLimits {
            max_per_issuer: 1,
            max_per_domain: 1,
            max_total: 1,
        });
        let now = chrono::Utc::now().timestamp();
        cache
            .check_and_insert("domain-1", EXTERNAL_ISSUER, "occupied", now + 60, now)
            .await
            .unwrap();
        let (token, _) = assertion_token(
            EXTERNAL_ISSUER,
            &assertion_audience(),
            "assertion-1",
            TEST_KID,
        );
        let error = exchange(&state, token, &cache).await.unwrap_err();
        assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
        let response = error.into_response();
        assert_eq!(
            response
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok()),
            Some("60")
        );
    }

    #[tokio::test]
    async fn unavailable_replay_store_rejects_before_identity_hydration() {
        let (_server, jwks_url) = jwks_server().await;
        let idp = test_idp(EXTERNAL_ISSUER, &jwks_url);
        let state = test_state(EXTERNAL_ISSUER, Some(idp), true, false, 0).await;
        let cache = AssertionReplayCache::new(Arc::new(UnavailableStore));
        let (token, _) = assertion_token(
            EXTERNAL_ISSUER,
            &assertion_audience(),
            "assertion-1",
            TEST_KID,
        );
        let error = exchange(&state, token, &cache).await.unwrap_err();
        assert_eq!(error.status(), StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(error.error_code(), "temporarily_unavailable");
        assert_eq!(
            error
                .into_response()
                .headers()
                .get("retry-after")
                .and_then(|v| v.to_str().ok()),
            Some("60")
        );
    }

    #[tokio::test]
    async fn invalid_jti_and_expired_within_skew_do_not_consume_entries() {
        let (_server, jwks_url) = jwks_server().await;
        let idp = test_idp(EXTERNAL_ISSUER, &jwks_url);
        let state = test_state(EXTERNAL_ISSUER, Some(idp), false, false, 0).await;
        let cache = test_replay_cache();
        let now = chrono::Utc::now().timestamp();
        for (jti, exp) in [
            (Value::Null, now + 30),
            (json!(""), now + 30),
            (json!("x".repeat(MAX_ID_LEN + 1)), now + 30),
            (json!("within-skew"), now - 1),
        ] {
            let claims = json!({
                "iss": EXTERNAL_ISSUER, "sub": "external-user",
                "aud": assertion_audience(), "exp": exp, "jti": jti,
            });
            let error = exchange(&state, make_jwt(&claims, Some(TEST_KID)), &cache)
                .await
                .unwrap_err();
            assert_eq!(error.error_code(), "invalid_grant");
        }
        assert!(
            cache
                .check_and_insert("domain-1", EXTERNAL_ISSUER, "within-skew", now + 30, now,)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn identity_provider_discovery_resolves_jwks() {
        let server = MockServer::start_async().await;
        let server_base_url = server.base_url();
        let jwks_uri = format!("{server_base_url}/keys");
        let discovery_document = json!({
            "issuer": server_base_url,
            "jwks_uri": jwks_uri,
        });
        let jwks = json!({"keys": [rsa_jwk(TEST_KID)]});
        server
            .mock_async(|when, then| {
                when.method(GET).path("/.well-known/openid-configuration");
                then.status(200)
                    .header("content-type", "application/json")
                    .json_body(discovery_document);
            })
            .await;
        server
            .mock_async(|when, then| {
                when.method(GET).path("/keys");
                then.status(200)
                    .header("content-type", "application/json")
                    .json_body(jwks);
            })
            .await;
        let idp = IdentityProvider {
            id: "idp-1".to_string(),
            oidc_discovery_url: Some(server_base_url),
            ..Default::default()
        };

        let Ok(jwks) = fetch_identity_provider_jwks(&idp).await else {
            panic!("valid discovery metadata should resolve JWKS");
        };
        assert_eq!(jwks.keys.len(), 1);
    }

    fn cached_entry(age: Duration) -> CachedJwks {
        let at = Instant::now().checked_sub(age).unwrap_or_else(Instant::now);
        CachedJwks {
            jwks: Arc::new(JwkSet { keys: Vec::new() }),
            fetched_at: at,
            attempted_at: at,
        }
    }

    fn unreachable_idp(id: &str) -> IdentityProvider {
        test_idp("https://issuer.example", "http://127.0.0.1:9/jwks.json").with_id(id)
    }

    trait WithId {
        fn with_id(self, id: &str) -> Self;
    }

    impl WithId for IdentityProvider {
        fn with_id(mut self, id: &str) -> Self {
            self.id = id.to_string();
            self
        }
    }

    #[tokio::test]
    async fn fresh_cached_jwks_is_served_without_fetching() {
        let idp = unreachable_idp("cache-fresh");
        JWKS_CACHE.insert(jwks_cache_key(&idp), cached_entry(Duration::from_secs(1)));
        let Ok((_, from_cache)) = cached_identity_provider_jwks(&idp, false).await else {
            panic!("fresh entry is served");
        };
        assert!(from_cache);
    }

    #[tokio::test]
    async fn forced_refresh_inside_cooldown_does_not_fetch() {
        let idp = unreachable_idp("cache-cooldown");
        JWKS_CACHE.insert(jwks_cache_key(&idp), cached_entry(Duration::from_secs(1)));
        let Ok((_, from_cache)) = cached_identity_provider_jwks(&idp, true).await else {
            panic!("cooldown serves the cached set");
        };
        assert!(from_cache);
    }

    #[tokio::test]
    async fn stale_jwks_is_served_when_the_idp_is_unreachable() {
        let idp = unreachable_idp("cache-stale");
        JWKS_CACHE.insert(
            jwks_cache_key(&idp),
            cached_entry(JWKS_CACHE_TTL + Duration::from_secs(1)),
        );
        let Ok((_, from_cache)) = cached_identity_provider_jwks(&idp, false).await else {
            panic!("stale entry within grace is served");
        };
        assert!(from_cache);
    }

    #[tokio::test]
    async fn jwks_beyond_stale_grace_is_not_served() {
        let idp = unreachable_idp("cache-expired");
        JWKS_CACHE.insert(
            jwks_cache_key(&idp),
            cached_entry(JWKS_STALE_GRACE + Duration::from_secs(1)),
        );
        assert!(cached_identity_provider_jwks(&idp, false).await.is_err());
    }

    #[tokio::test]
    async fn failed_fetch_starts_the_cooldown() {
        let idp = unreachable_idp("cache-failed-attempt");
        JWKS_CACHE.insert(
            jwks_cache_key(&idp),
            cached_entry(JWKS_CACHE_TTL + Duration::from_secs(1)),
        );
        // Fails the fetch, serves stale, and records the attempt.
        assert!(cached_identity_provider_jwks(&idp, false).await.is_ok());
        let Some((_, _, attempt_age)) = jwks_cache_lookup(&jwks_cache_key(&idp)) else {
            panic!("entry stays cached");
        };
        assert!(attempt_age < JWKS_REFRESH_COOLDOWN);
        assert!(jwks_usable(
            JWKS_CACHE_TTL + Duration::from_secs(1),
            attempt_age,
            false
        ));
    }

    #[test]
    fn only_key_errors_trigger_a_refresh() {
        assert!(is_key_error(&TokenVerificationError::UnknownKeyId(
            "k".into()
        )));
        assert!(is_key_error(&TokenVerificationError::Malformed(
            jsonwebtoken::errors::ErrorKind::InvalidSignature.into()
        )));
        assert!(!is_key_error(&TokenVerificationError::InvalidAudience));
        assert!(!is_key_error(&TokenVerificationError::Malformed(
            jsonwebtoken::errors::ErrorKind::ExpiredSignature.into()
        )));
    }

    #[test]
    fn replacing_an_entry_does_not_evict() {
        let cache: DashMap<String, CachedJwks> = DashMap::new();
        for i in 0..JWKS_CACHE_MAX_ENTRIES {
            cache.insert(format!("k{i}"), cached_entry(Duration::from_secs(i as u64)));
        }
        jwks_cache_make_room(&cache, "k0", Instant::now());
        assert_eq!(cache.len(), JWKS_CACHE_MAX_ENTRIES);
    }

    #[test]
    fn jwks_cache_is_bounded() {
        let cache: DashMap<String, CachedJwks> = DashMap::new();
        for i in 0..JWKS_CACHE_MAX_ENTRIES {
            cache.insert(format!("k{i}"), cached_entry(Duration::from_secs(i as u64)));
        }
        jwks_cache_make_room(&cache, "new", Instant::now());
        assert_eq!(cache.len(), JWKS_CACHE_MAX_ENTRIES - 1);
        assert!(
            !cache.contains_key(&format!("k{}", JWKS_CACHE_MAX_ENTRIES - 1)),
            "the oldest entry is evicted"
        );
    }

    async fn error_for(state: &crate::keystone::ServiceState, token: String) -> Oauth2TokenError {
        let Err(error) = exchange(state, token, &test_replay_cache()).await else {
            panic!("the assertion should be rejected");
        };
        error
    }

    fn assertion_claims() -> Value {
        json!({
            "iss": EXTERNAL_ISSUER,
            "sub": "external-user",
            "aud": assertion_audience(),
            "exp": chrono::Utc::now().timestamp() + 45,
            "jti": "assertion-1",
        })
    }

    #[tokio::test]
    async fn external_exchange_rejects_forged_assertions() {
        use base64::Engine as _;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        use jsonwebtoken::{Algorithm, EncodingKey, Header, encode};
        use openstack_keystone_key_repository::asymmetric::{
            SigningAlgorithm, generate_keypair, to_encoding_key,
        };

        let (_server, jwks_url) = jwks_server().await;
        let idp = test_idp(EXTERNAL_ISSUER, &jwks_url);
        let state = test_state(EXTERNAL_ISSUER, Some(idp), false, false, 0).await;
        let claims = assertion_claims();
        let genuine = make_jwt(&claims, Some(TEST_KID));
        let parts: Vec<&str> = genuine.split('.').collect();

        let mut changed = claims.clone();
        changed["sub"] = json!("admin");
        let tampered_payload = format!(
            "{}.{}.{}",
            parts[0],
            URL_SAFE_NO_PAD.encode(changed.to_string()),
            parts[2]
        );

        let other_key = generate_keypair(SigningAlgorithm::Rs256).unwrap();
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some(TEST_KID.to_string());
        let foreign_key = encode(&header, &claims, &to_encoding_key(&other_key).unwrap()).unwrap();

        let mut header = Header::new(Algorithm::HS256);
        header.kid = Some(TEST_KID.to_string());
        let secret = EncodingKey::from_secret(b"not-the-rsa-key").unwrap();
        let symmetric = encode(&header, &claims, &secret).unwrap();

        let unsigned = format!(
            "{}.{}.",
            URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#),
            parts[1]
        );

        for (what, token) in [
            ("tampered payload", tampered_payload),
            ("another key under the trusted kid", foreign_key),
            ("unknown kid", make_jwt(&claims, Some("other-kid"))),
            ("HS256", symmetric),
            ("alg=none", unsigned),
        ] {
            let error = error_for(&state, token).await;
            assert_eq!(error.error_code(), "invalid_grant", "{what}");
            assert_eq!(error.status(), StatusCode::BAD_REQUEST, "{what}");
        }
    }

    #[tokio::test]
    async fn external_exchange_rejects_long_lived_and_old_assertions() {
        let (_server, jwks_url) = jwks_server().await;
        let idp = test_idp(EXTERNAL_ISSUER, &jwks_url);
        let state = test_state(EXTERNAL_ISSUER, Some(idp), false, false, 0).await;
        let now = chrono::Utc::now().timestamp();
        for (what, iat, exp) in [
            ("expiry too far ahead without iat", None, now + 600),
            ("lifetime over 300s", Some(now), now + 600),
            ("issued over 300s ago", Some(now - 360), now + 45),
            ("issued in the future", Some(now + 600), now + 660),
        ] {
            let mut claims = assertion_claims();
            claims["exp"] = json!(exp);
            if let Some(iat) = iat {
                claims["iat"] = json!(iat);
            }
            let error = error_for(&state, make_jwt(&claims, Some(TEST_KID))).await;
            assert_eq!(error.error_code(), "invalid_grant", "{what}");
        }
    }

    #[tracing_test::traced_test]
    #[tokio::test]
    async fn external_exchange_does_not_log_an_untrusted_issuer() {
        let issuer = "https://attacker-issuer.example/\nforged log line";
        let state = test_state(issuer, None, false, false, 0).await;
        let (token, _) = assertion_token(issuer, &assertion_audience(), "assertion-1", TEST_KID);

        let error = error_for(&state, token).await;

        assert_eq!(error.error_code(), "invalid_grant");
        assert!(!logs_contain("attacker-issuer"));
        assert!(!logs_contain("forged log line"));
    }

    #[tokio::test]
    async fn static_jwks_url_is_preferred_over_discovery() {
        let (server, jwks_url) = jwks_server().await;
        let discovery = server
            .mock_async(|when, then| {
                when.method(GET).path("/.well-known/openid-configuration");
                then.status(500);
            })
            .await;
        let idp = IdentityProvider {
            oidc_discovery_url: Some(server.base_url()),
            ..test_idp(EXTERNAL_ISSUER, &jwks_url)
        };

        assert!(fetch_identity_provider_jwks(&idp).await.is_ok());
        discovery.assert_calls_async(0).await;
    }

    #[tokio::test]
    async fn key_fetch_failures_are_server_errors() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|when, then| {
                when.method(GET).path("/.well-known/openid-configuration");
                then.status(200).json_body(json!({
                    "issuer": "https://other.example",
                    "jwks_uri": "https://other.example/keys",
                }));
            })
            .await;
        server
            .mock_async(|when, then| {
                when.method(GET).path("/jwks");
                then.status(500);
            })
            .await;
        // Unique ids: the key cache is process-wide and mock servers reuse
        // ports, so another test may have cached keys for the same URL.
        let mismatched_discovery = IdentityProvider {
            id: uuid::Uuid::new_v4().to_string(),
            oidc_discovery_url: Some(server.base_url()),
            ..Default::default()
        };
        let failing_jwks = IdentityProvider {
            id: uuid::Uuid::new_v4().to_string(),
            ..test_idp(EXTERNAL_ISSUER, &format!("{}/jwks", server.base_url()))
        };

        for (what, idp) in [
            ("issuer mismatch", mismatched_discovery),
            ("unreachable keys", failing_jwks),
        ] {
            let state = test_state(EXTERNAL_ISSUER, Some(idp), false, false, 0).await;
            let token = make_jwt(&assertion_claims(), Some(TEST_KID));
            let error = error_for(&state, token).await;
            assert_eq!(
                error.status(),
                StatusCode::INTERNAL_SERVER_ERROR,
                "{what}: {}",
                error.error_code()
            );
        }
    }
}
