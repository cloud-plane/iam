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
//! # OAuth2 access tokens as bearers of Keystone's own API
//!
//! The OAuth2 provider issues `aud: openstack-apis` access tokens that
//! downstream services verify offline (ADR 0026 §4). This module lets
//! Keystone's own API accept three kinds of them (ADR 0049 section 9): the
//! `client_credentials` token, the token exchanged for an external
//! assertion and a user's own unscoped token.
//!
//! The token is an anchor, not a source of authority. Keystone verifies it
//! and then checks what it was minted from against live state.
//!
//! - A `client_credentials` client is run through the mapping engine again,
//!   exactly as `/token` did. The roles in the token are never used.
//! - An external assertion is not kept, so its mapping cannot be run again.
//!   The chain named by the token is checked live
//!   ([`super::exchange_chain`]), and the roles are those the matched rule of
//!   the unchanged ruleset assigns. The roles in the token are never used.
//!
//! - A user's own `openstack:api` token is unscoped and role-free. The client
//!   and the user are checked live, and the context holds no roles.
//!
//! Everything else is refused. Delegated tokens (service grant, on-behalf-of)
//! keep their SVID-bound path ([`super::bound_bearer`]), and the OIDC access
//! token has no OpenStack audience.

use std::collections::HashSet;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use thiserror::Error;

use openstack_keystone_core_types::auth::{
    AuthenticationContext, AuthenticationError, AuthenticationResultBuilder, AuthzInfoBuilder,
    IdentityInfo, PrincipalIdentityInfoBuilder, PrincipalInfo, ScopeInfo, SecurityContext,
    UserIdentityInfoBuilder,
};
use openstack_keystone_core_types::mapping::MappingContext;
use openstack_keystone_core_types::mapping::resolution::IdentitySource;
use openstack_keystone_core_types::oauth2_client::{
    Confirmation, DelegationContext, ExchangeChain, GrantType, OpenStackAccessTokenClaims,
};
use openstack_keystone_core_types::resource::Domain;

use crate::auth::{ExecutionContext, ValidatedSecurityContext};
use crate::keystone::ServiceState;
use crate::oauth2_client::exchange_chain::{
    EXTERNAL_ASSERTION_AMR, ExternalGrant, external_assertion_grant,
};
use crate::oauth2_client::hydrate_client_credentials_context;
use crate::oauth2_client::verify::verify_openstack_access_token;
use crate::oauth2_key::Oauth2KeyProviderError;

/// The OpenStack service type of Keystone, accepted in a narrowed `aud`.
const IDENTITY_SERVICE_TYPE: &str = "identity";

/// `token_use` of an access token for OpenStack services.
const ACCESS_TOKEN_USE: &str = "access";

/// Why the token was not accepted. The caller answers `401` for every one of
/// them except [`Self::Provider`], a failure that says nothing about the
/// token and is answered as unavailable; the reason is for the log only.
#[derive(Debug, Error)]
pub enum AccessBearerError {
    /// No `public_endpoint` is configured, so no issuer can be trusted.
    #[error("no public endpoint is configured")]
    NoIssuer,
    /// Malformed, expired, revoked or signed by another party.
    #[error("the access token is not valid: {0}")]
    InvalidToken(String),
    /// A valid token of a kind the API does not accept.
    #[error("this kind of access token is not accepted by the API")]
    NotSupported,
    /// The client, mapping or chain behind the token is gone or changed.
    #[error("the client behind the access token is no longer usable: {0}")]
    ClientGone(String),
    /// The user or domain behind the token is gone or disabled.
    #[error("the subject of the access token is no longer usable: {0}")]
    SubjectGone(String),
    /// A storage or provider failure.
    #[error("{0}")]
    Provider(String),
}

impl AccessBearerError {
    /// The `reason` label of the authentication metrics.
    #[must_use]
    pub const fn metric_reason(&self) -> &'static str {
        match self {
            Self::NoIssuer => "NoIssuer",
            Self::InvalidToken(_) => "InvalidToken",
            Self::NotSupported => "NotSupported",
            Self::ClientGone(_) => "ClientGone",
            Self::SubjectGone(_) => "SubjectGone",
            Self::Provider(_) => "ProviderError",
        }
    }
}

/// Whether the credential looks like an access token of the OAuth2 provider
/// (a JWT whose payload has `token_use: access`). Nothing is verified: the
/// result only selects the verifier, and legacy JWS tokens never carry the
/// claim.
///
/// The `client_credentials` token is told apart from a Keystone OAuth2 token
/// by this claim only, because it keeps the default `typ: JWT`. The token
/// service takes `typ: at+jwt` first (`detect_format`), so the issuer must
/// never give the access token that `typ`; a test pins the routing.
#[must_use]
pub fn looks_like_access_token(credential: &str) -> bool {
    let mut segments = credential.split('.');
    let (Some(_), Some(payload), Some(_), None) = (
        segments.next(),
        segments.next(),
        segments.next(),
        segments.next(),
    ) else {
        return false;
    };
    peek(payload, "token_use").as_deref() == Some(ACCESS_TOKEN_USE)
}

/// Authenticate an OAuth2 access token presented to the API.
///
/// Returns the freshly resolved context together with the token's `cnf`, which
/// the caller must enforce against the request's DPoP proof.
///
/// # Errors
/// [`AccessBearerError`] for every refusal.
pub async fn authenticate_access_bearer(
    state: &ServiceState,
    token: &str,
) -> Result<(ValidatedSecurityContext, Option<Confirmation>), AccessBearerError> {
    let (public_endpoint, signing_algorithm) = {
        let config = state.config_manager.config.read().await;
        (
            config.default.public_endpoint.clone(),
            crate::oauth2_key::signing_algorithm(config.oauth2.signing_algorithm),
        )
    };
    let prefix = format!(
        "{}/v4/oauth2/",
        public_endpoint
            .map(|e| e.to_string())
            .ok_or(AccessBearerError::NoIssuer)?
            .trim_end_matches('/')
    );
    let domain_id = token
        .split('.')
        .nth(1)
        .and_then(|payload| peek(payload, "iss"))
        .and_then(|iss| iss.strip_prefix(&prefix).map(str::to_string))
        .filter(|d| !d.is_empty() && !d.contains('/'))
        .ok_or_else(|| AccessBearerError::InvalidToken("unknown issuer".into()))?;
    let issuer = format!("{prefix}{domain_id}");

    let keys = state.provider.get_oauth2_key_provider();
    let jwks = keys.jwks(state, &domain_id).await.map_err(|e| match e {
        // An issuer naming a domain without keys is a bad token.
        Oauth2KeyProviderError::NotFound(_) => AccessBearerError::InvalidToken(e.to_string()),
        e => AccessBearerError::Provider(e.to_string()),
    })?;
    // The domain comes from the unverified `iss`, so nothing but the key
    // lookup may happen before the signature is checked. The revocation
    // list is read afterwards, as a point lookup of the verified `jti`: a
    // forged token must not cost a read of the whole list.
    let claims = verify_openstack_access_token(
        token,
        &jwks,
        signing_algorithm,
        std::slice::from_ref(&issuer),
        Some(IDENTITY_SERVICE_TYPE),
        &HashSet::new(),
    )
    .map_err(|e| AccessBearerError::InvalidToken(e.to_string()))?;
    if keys
        .is_jti_revoked(state, &domain_id, &claims.jti)
        .await
        .map_err(|e| AccessBearerError::Provider(e.to_string()))?
    {
        return Err(AccessBearerError::InvalidToken(format!(
            "jti `{}` has been revoked",
            claims.jti
        )));
    }

    if claims.act.is_some() || !matches!(claims.delegation_context, DelegationContext::Plain) {
        return Err(AccessBearerError::NotSupported);
    }
    let external = matches!(
        claims.exchange_chain,
        Some(ExchangeChain::ExternalAssertion { .. })
    ) || claims.amr.iter().any(|m| m == EXTERNAL_ASSERTION_AMR);
    let vsc = if external {
        rehydrate_external(state, &domain_id, &claims).await?
    } else if claims.is_user_token() {
        // Unscoped and role-free here; `OpenStack-Target` binds it later.
        rehydrate_user(state, &domain_id, &claims).await?
    } else if claims.amr != ["client_credentials"] {
        return Err(AccessBearerError::NotSupported);
    } else {
        rehydrate(state, &domain_id, &claims).await?
    };
    Ok((vsc, claims.cnf))
}

/// Build the context of a user's own `openstack:api` token, after checking
/// that what stands behind it still holds: the client may still ask for the
/// scope, the refresh family it was issued with (if any) is not revoked, and
/// the user and their domain are enabled.
///
/// The context is unscoped and holds no roles, whatever the token says.
async fn rehydrate_user(
    state: &ServiceState,
    domain_id: &str,
    claims: &OpenStackAccessTokenClaims,
) -> Result<ValidatedSecurityContext, AccessBearerError> {
    let exec = ExecutionContext::internal(state);
    let provider_error = |e: &dyn std::fmt::Display| AccessBearerError::Provider(e.to_string());
    let gone = |what: &str| AccessBearerError::SubjectGone(what.to_string());

    let scopes: Vec<String> = claims
        .scope
        .as_deref()
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_string)
        .collect();

    state
        .provider
        .get_oauth2_client_provider()
        .get_by_client_id(&exec, &claims.client_id)
        .await
        .map_err(|e| provider_error(&e))?
        .filter(|c| {
            c.domain_id == domain_id
                && c.may_request_openstack_api()
                && c.may_request_openstack_scopes(&scopes)
        })
        .ok_or_else(|| {
            AccessBearerError::ClientGone(
                "unknown client, or one that may not request these scopes".into(),
            )
        })?;
    if let Some(family_id) = &claims.family_id
        && !state
            .provider
            .get_oauth2_session_provider()
            .is_refresh_token_family_live(state, family_id)
            .await
            .map_err(|e| provider_error(&e))?
    {
        return Err(AccessBearerError::InvalidToken(
            "the refresh token family has been revoked".into(),
        ));
    }
    let user = state
        .provider
        .get_identity_provider()
        .get_user(&exec, &claims.sub)
        .await
        .map_err(|e| provider_error(&e))?
        .filter(|u| u.enabled && u.domain_id == domain_id)
        .ok_or_else(|| gone("unknown or disabled user"))?;
    state
        .provider
        .get_resource_provider()
        .get_domain(&exec, domain_id)
        .await
        .map_err(|e| provider_error(&e))?
        .filter(|d| d.enabled)
        .ok_or_else(|| gone("unknown or disabled domain"))?;

    let expires_at = chrono::DateTime::from_timestamp(claims.exp, 0)
        .ok_or_else(|| AccessBearerError::InvalidToken("invalid expiry".into()))?;
    let auth_result = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::OAuth2AccessToken { scopes })
        .principal(PrincipalInfo {
            identity: IdentityInfo::User(
                UserIdentityInfoBuilder::default()
                    .user_id(&claims.sub)
                    .user(user)
                    .build()
                    .map_err(|e| provider_error(&e))?,
            ),
        })
        .authorization(
            AuthzInfoBuilder::default()
                .scope(ScopeInfo::Unscoped)
                .build()
                .map_err(|e| provider_error(&e))?,
        )
        .expires_at(expires_at)
        .build()
        .map_err(|e| provider_error(&e))?;
    let ctx = SecurityContext::try_from(auth_result).map_err(|e| provider_error(&e))?;
    ValidatedSecurityContext::new_for_scope(ctx, ScopeInfo::Unscoped, state)
        .await
        .map_err(|e| match e {
            AuthenticationError::Provider { .. } => provider_error(&e),
            e => AccessBearerError::SubjectGone(e.to_string()),
        })
}

/// Run the client named by the token through the mapping engine again and
/// check that it still is the principal and the ruleset the token was minted
/// from.
async fn rehydrate(
    state: &ServiceState,
    domain_id: &str,
    claims: &OpenStackAccessTokenClaims,
) -> Result<ValidatedSecurityContext, AccessBearerError> {
    let client = state
        .provider
        .get_oauth2_client_provider()
        .get_by_client_id(&ExecutionContext::internal(state), &claims.client_id)
        .await
        .map_err(|e| AccessBearerError::Provider(e.to_string()))?
        .filter(|c| c.enabled && c.domain_id == domain_id)
        .filter(|c| c.grant_types.contains(&GrantType::ClientCredentials))
        .ok_or_else(|| AccessBearerError::ClientGone("unknown or disabled client".into()))?;

    let (vsc, ruleset_version) = hydrate_client_credentials_context(state, &client)
        .await
        .map_err(|e| match e {
            // A storage failure is not a verdict on the client.
            AuthenticationError::Provider { .. } => AccessBearerError::Provider(e.to_string()),
            e => AccessBearerError::ClientGone(e.to_string()),
        })?;
    if ruleset_version != claims.keystone_ruleset_version {
        return Err(AccessBearerError::ClientGone(
            "the mapping ruleset changed since the token was issued".into(),
        ));
    }
    let same_subject = matches!(
        &vsc.inner().principal().identity,
        openstack_keystone_core_types::auth::IdentityInfo::Principal(p) if p.id == claims.sub
    );
    if !same_subject {
        return Err(AccessBearerError::ClientGone(
            "the token subject is not the client's principal".into(),
        ));
    }
    Ok(vsc)
}

/// Rebuild the context of a token exchanged for an external assertion, after
/// its chain has been checked against live state.
async fn rehydrate_external(
    state: &ServiceState,
    domain_id: &str,
    claims: &OpenStackAccessTokenClaims,
) -> Result<ValidatedSecurityContext, AccessBearerError> {
    let provider_error = |e: &dyn std::fmt::Display| AccessBearerError::Provider(e.to_string());

    let Some(ExchangeChain::ExternalAssertion {
        issuer,
        matched_rule_name,
        ..
    }) = &claims.exchange_chain
    else {
        return Err(AccessBearerError::ClientGone(
            "the token does not name its chain".into(),
        ));
    };
    let ExternalGrant { user, scope, roles } = external_assertion_grant(state, domain_id, claims)
        .await
        .map_err(|e| provider_error(&e))?
        .ok_or_else(|| {
            AccessBearerError::ClientGone("the exchange chain no longer holds".into())
        })?;

    let source = IdentitySource::TokenExchange {
        issuer: issuer.clone(),
    };
    let mut principal = PrincipalIdentityInfoBuilder::default();
    principal
        .id(&claims.sub)
        .resolved_user_name(&claims.openstack_context.user_name)
        .issuer(source.to_string_key());
    if let Some(domain_id) = &user.domain_id {
        principal.domain(Domain {
            id: domain_id.clone(),
            description: None,
            enabled: true,
            name: String::new(),
            extra: Default::default(),
            options: Default::default(),
        });
    }
    let expires_at = chrono::DateTime::from_timestamp(claims.exp, 0)
        .ok_or_else(|| AccessBearerError::InvalidToken("invalid expiry".into()))?;
    let auth_result = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::Mapping(MappingContext {
            mapping_id: user.mapping_id,
            matched_rule_name: matched_rule_name.clone(),
            virtual_user_id: claims.sub.clone(),
            is_system: user.is_system,
        }))
        .principal(PrincipalInfo {
            identity: IdentityInfo::Principal(principal.build().map_err(|e| provider_error(&e))?),
        })
        .authorization(
            AuthzInfoBuilder::default()
                .scope(scope.clone())
                .roles(roles)
                .build()
                .map_err(|e| provider_error(&e))?,
        )
        .expires_at(expires_at)
        .build()
        .map_err(|e| provider_error(&e))?;

    let ctx = SecurityContext::try_from(auth_result).map_err(|e| provider_error(&e))?;
    ValidatedSecurityContext::new_for_scope(ctx, scope, state)
        .await
        .map_err(|e| match e {
            AuthenticationError::Provider { .. } => provider_error(&e),
            e => AccessBearerError::ClientGone(e.to_string()),
        })
}

/// A string claim of a JWT payload segment, read without verifying anything.
fn peek(payload: &str, claim: &str) -> Option<String> {
    let bytes = URL_SAFE_NO_PAD.decode(payload).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&bytes).ok()?;
    value.get(claim)?.as_str().map(str::to_string)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    use jsonwebtoken::{Algorithm, EncodingKey, Header, encode, jwk::JwkSet};
    use openstack_keystone_core_types::oauth2_client::{
        ActClaim, ActSubType, Audience, OpenStackContext, OpenStackScope,
    };
    use openstack_keystone_key_repository::asymmetric::{
        ActiveKeys, SigningAlgorithm, generate_keypair, to_encoding_key,
    };

    use crate::mocks::MockOauth2KeyProvider;
    use crate::oauth2_client::exchange_chain::tests::{
        External, exchange_client, external_claims, external_provider,
    };
    use crate::provider::Provider;
    use crate::tests::get_mocked_state;

    const ISSUER: &str = "https://ks.example/v4/oauth2/domain-1";

    fn claims() -> OpenStackAccessTokenClaims {
        let now = chrono::Utc::now().timestamp();
        OpenStackAccessTokenClaims {
            exchange_chain: None,
            iss: ISSUER.to_string(),
            sub: "shadow-user".to_string(),
            aud: Audience::control_plane(),
            client_id: "client-1".to_string(),
            exp: now + 900,
            iat: now,
            nbf: now,
            jti: "jti-1".to_string(),
            keystone_ruleset_version: 1,
            amr: vec!["client_credentials".to_string()],
            token_use: "access".to_string(),
            delegation_context: DelegationContext::Plain,
            act: None,
            openstack_context: OpenStackContext {
                user_id: "shadow-user".to_string(),
                user_name: "client-1".to_string(),
                user_domain_id: None,
                scope: OpenStackScope::Project {
                    project_id: "project-1".to_string(),
                    project_domain_id: "domain-1".to_string(),
                    roles: Vec::new(),
                },
                roles: Vec::new(),
            },
            cnf: None,
            family_id: None,
            scope: None,
        }
    }

    /// A signed token and the JWKS that verifies it.
    fn sign(claims: &OpenStackAccessTokenClaims) -> (String, JwkSet) {
        openstack_keystone_jwt_crypto::install().unwrap();
        let material = generate_keypair(SigningAlgorithm::Es256).unwrap();
        let key: EncodingKey = to_encoding_key(&material).unwrap();
        let mut header = Header::new(Algorithm::ES256);
        header.kid = Some(material.kid.clone());
        let token = encode(&header, claims, &key).unwrap();
        let jwks = crate::oauth2_key::jwks::active_keys_to_jwk_set(&ActiveKeys {
            primary: material,
            previous: None,
        })
        .unwrap();
        (token, jwks)
    }

    async fn run(token: &str, keys: MockOauth2KeyProvider) -> Result<(), AccessBearerError> {
        let mut config = openstack_keystone_config::Config::default();
        config.default.public_endpoint = Some("https://ks.example".parse().unwrap());
        let state = get_mocked_state(
            Some(config),
            Some(Provider::mocked_builder().mock_oauth2_key(keys)),
        )
        .await;
        authenticate_access_bearer(&state, token).await.map(|_| ())
    }

    #[tokio::test]
    async fn test_forged_token_does_not_read_the_revocation_list() {
        // Signed by a key that is not the domain's.
        let (token, _) = sign(&claims());
        let (_, other_jwks) = sign(&claims());
        let mut keys = MockOauth2KeyProvider::new();
        keys.expect_jwks()
            .returning(move |_, _| Ok(other_jwks.clone()));
        keys.expect_revoked_jtis().never();
        keys.expect_is_jti_revoked().never();
        assert!(matches!(
            run(&token, keys).await,
            Err(AccessBearerError::InvalidToken(_))
        ));
    }

    #[tokio::test]
    async fn test_revoked_jti_is_rejected() {
        let (token, jwks) = sign(&claims());
        let mut keys = MockOauth2KeyProvider::new();
        keys.expect_jwks().returning(move |_, _| Ok(jwks.clone()));
        keys.expect_revoked_jtis().never();
        keys.expect_is_jti_revoked()
            .withf(|_, d, j| d == "domain-1" && j == "jti-1")
            .once()
            .returning(|_, _, _| Ok(true));
        assert!(matches!(
            run(&token, keys).await,
            Err(AccessBearerError::InvalidToken(m)) if m.contains("revoked")
        ));
    }

    #[tokio::test]
    async fn test_delegated_and_actor_tokens_are_not_supported() {
        let mut delegated = claims();
        delegated.delegation_context = DelegationContext::Trust {
            project_id: "project-1".into(),
        };
        let mut actor = claims();
        actor.act = Some(ActClaim {
            client_id: "svc".into(),
            sub_type: ActSubType::Spiffe,
            sub: "spiffe://x/y".into(),
        });
        for c in [delegated, actor] {
            let (token, jwks) = sign(&c);
            let mut keys = MockOauth2KeyProvider::new();
            keys.expect_jwks().returning(move |_, _| Ok(jwks.clone()));
            keys.expect_is_jti_revoked().returning(|_, _, _| Ok(false));
            let res = run(&token, keys).await;
            // Delegation invariants may refuse a hand-built token first;
            // either way it must not authenticate.
            assert!(
                matches!(
                    res,
                    Err(AccessBearerError::NotSupported | AccessBearerError::InvalidToken(_))
                ),
                "{res:?}"
            );
        }
    }

    /// A user's own token, as the human grants mint it.
    fn user_claims() -> OpenStackAccessTokenClaims {
        let mut user = claims();
        user.sub = "user-1".into();
        user.amr = vec!["pwd".into()];
        user.openstack_context.user_id = "user-1".into();
        user.openstack_context.scope = OpenStackScope::Unscoped;
        user.openstack_context.roles = Vec::new();
        assert!(user.is_user_token());
        user
    }

    /// What stands behind a user's token, each part optionally gone.
    struct UserSetup {
        may_request: bool,
        may_request_account: bool,
        user: Option<bool>,
        domain_enabled: bool,
        /// Of the refresh family a token with `fid` names.
        family_live: bool,
    }

    impl Default for UserSetup {
        fn default() -> Self {
            Self {
                may_request: true,
                may_request_account: false,
                user: Some(true),
                domain_enabled: true,
                family_live: true,
            }
        }
    }

    async fn run_user(
        token_claims: &OpenStackAccessTokenClaims,
        setup: UserSetup,
    ) -> Result<(ValidatedSecurityContext, Option<Confirmation>), AccessBearerError> {
        use openstack_keystone_core_types::identity::UserResponseBuilder;
        use openstack_keystone_core_types::resource::{DomainBuilder, DomainRef};

        let (token, jwks) = sign(token_claims);
        let mut keys = MockOauth2KeyProvider::new();
        keys.expect_jwks().returning(move |_, _| Ok(jwks.clone()));
        keys.expect_is_jti_revoked().returning(|_, _, _| Ok(false));
        let mut clients = crate::mocks::MockOauth2ClientProvider::new();
        let mut registered = client(true, "domain-1", Vec::new());
        if setup.may_request {
            registered.allowed_scopes = vec!["openstack:api".into()];
        }
        if setup.may_request_account {
            registered.allowed_scopes.push("openstack:account".into());
        }
        clients
            .expect_get_by_client_id()
            .returning(move |_, _| Ok(Some(registered.clone())));
        let mut sessions = crate::mocks::MockOauth2SessionProvider::default();
        let family_live = setup.family_live;
        sessions
            .expect_is_refresh_token_family_live()
            .returning(move |_, id: &'_ str| {
                assert_eq!(id, "family-1");
                Ok(family_live)
            });
        let mut identity = crate::mocks::MockIdentityProvider::default();
        identity.expect_get_user().returning(move |_, id: &'_ str| {
            Ok(setup.user.map(|enabled| {
                UserResponseBuilder::default()
                    .id(id)
                    .domain_id("domain-1")
                    .enabled(enabled)
                    .name(id)
                    .build()
                    .unwrap()
            }))
        });
        let mut resource = crate::mocks::MockResourceProvider::default();
        let enabled = setup.domain_enabled;
        resource
            .expect_get_domain()
            .returning(move |_, id: &'_ str| {
                Ok(Some(
                    DomainBuilder::default()
                        .id(id)
                        .name(id)
                        .enabled(enabled)
                        .build()
                        .unwrap(),
                ))
            });
        resource
            .expect_get_domain_ref()
            .returning(|_, id: &'_ str| {
                Ok(Some(DomainRef {
                    id: id.to_string(),
                    name: id.to_string(),
                    enabled: true,
                    ..Default::default()
                }))
            });
        let mut config = openstack_keystone_config::Config::default();
        config.default.public_endpoint = Some("https://ks.example".parse().unwrap());
        let state = get_mocked_state(
            Some(config),
            Some(
                Provider::mocked_builder()
                    .mock_oauth2_key(keys)
                    .mock_oauth2_client(clients)
                    .mock_identity(identity)
                    .mock_resource(resource)
                    .mock_oauth2_session(sessions),
            ),
        )
        .await;
        authenticate_access_bearer(&state, &token).await
    }

    #[tokio::test]
    async fn test_user_token_ends_with_its_refresh_family() {
        let mut token_claims = user_claims();
        token_claims.family_id = Some("family-1".into());
        assert!(
            run_user(&token_claims, UserSetup::default()).await.is_ok(),
            "a live family keeps the token"
        );
        let res = run_user(
            &token_claims,
            UserSetup {
                family_live: false,
                ..Default::default()
            },
        )
        .await;
        assert!(
            matches!(&res, Err(AccessBearerError::InvalidToken(m)) if m.contains("revoked")),
            "{:?}",
            res.err()
        );
    }

    #[tokio::test]
    async fn test_user_token_is_accepted_unscoped_and_role_free() {
        let token_claims = user_claims();
        let (vsc, cnf) = run_user(&token_claims, UserSetup::default()).await.unwrap();
        assert!(cnf.is_none());
        let ctx = vsc.inner();
        assert!(matches!(
            ctx.authentication_context(),
            AuthenticationContext::OAuth2AccessToken { .. }
        ));
        assert_eq!(ctx.principal().get_user_id(), "user-1");
        let authz = ctx.authorization().unwrap();
        assert_eq!(authz.scope, ScopeInfo::Unscoped);
        assert!(authz.effective_roles().is_none_or(|r| r.is_empty()));
        assert_eq!(
            ctx.expires_at().map(|e| e.timestamp()),
            Some(token_claims.exp)
        );
    }

    #[tokio::test]
    async fn test_user_token_carries_its_scopes_while_the_client_may_have_them() {
        let mut token_claims = user_claims();
        token_claims.scope = Some("openstack:api openstack:account".into());
        let registered = UserSetup {
            may_request_account: true,
            ..Default::default()
        };
        let (vsc, _) = run_user(&token_claims, registered).await.unwrap();
        assert!(matches!(
            vsc.inner().authentication_context(),
            AuthenticationContext::OAuth2AccessToken { scopes }
                if scopes == &["openstack:api", "openstack:account"]
        ));

        let res = run_user(&token_claims, UserSetup::default()).await;
        assert!(
            matches!(res, Err(AccessBearerError::ClientGone(_))),
            "{:?}",
            res.map(|_| ())
        );
    }

    #[tokio::test]
    async fn test_token_with_roles_or_scope_is_not_a_user_token() {
        let mut with_roles = user_claims();
        with_roles.openstack_context.roles = vec!["admin".into()];
        let mut with_scope = user_claims();
        with_scope.openstack_context.scope = OpenStackScope::Project {
            project_id: "project-1".into(),
            project_domain_id: "domain-1".into(),
            roles: Vec::new(),
        };
        for token_claims in [with_roles, with_scope] {
            let res = run_user(&token_claims, UserSetup::default()).await;
            assert!(
                matches!(res, Err(AccessBearerError::NotSupported)),
                "{:?}",
                res.map(|_| ())
            );
        }
    }

    #[tokio::test]
    async fn test_user_token_ends_with_what_stands_behind_it() {
        for (what, setup) in [
            (
                "client",
                UserSetup {
                    may_request: false,
                    ..Default::default()
                },
            ),
            (
                "user gone",
                UserSetup {
                    user: None,
                    ..Default::default()
                },
            ),
            (
                "user disabled",
                UserSetup {
                    user: Some(false),
                    ..Default::default()
                },
            ),
            (
                "domain disabled",
                UserSetup {
                    domain_enabled: false,
                    ..Default::default()
                },
            ),
        ] {
            let res = run_user(&user_claims(), setup).await;
            let reason = res.as_ref().err().map(AccessBearerError::metric_reason);
            let expected = if what == "client" {
                "ClientGone"
            } else {
                "SubjectGone"
            };
            assert_eq!(reason, Some(expected), "{what}");
        }
    }

    #[tokio::test]
    async fn test_user_context_takes_the_requested_target() {
        use openstack_keystone_core_types::resource::{DomainRef, ProjectRef};

        let (vsc, _) = run_user(&user_claims(), UserSetup::default())
            .await
            .unwrap();
        let mut ctx = vsc.inner().clone();
        let domain = DomainRef {
            id: "domain-1".into(),
            name: "domain-1".into(),
            enabled: true,
            ..Default::default()
        };
        let project = ScopeInfo::Project {
            project: ProjectRef {
                id: "project-1".into(),
                name: "project-1".into(),
                domain_id: "domain-1".into(),
                enabled: true,
                ..Default::default()
            },
            project_domain: domain.clone(),
        };
        for scope in [
            ScopeInfo::Domain(domain),
            project,
            ScopeInfo::System("all".into()),
        ] {
            // The token itself stays unscoped; a request binds it to the
            // target it names (`OpenStack-Target`), roles resolved live.
            assert!(
                ctx.set_authorization_scope(scope.clone()).is_ok(),
                "{scope:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_reserved_amr_user_token_is_not_a_user_token() {
        let mut token_claims = user_claims();
        token_claims.amr = vec!["client_credentials".into()];
        let res = run_user(&token_claims, UserSetup::default()).await;
        // Treated as the client's token, which this client is not.
        assert!(
            matches!(res, Err(AccessBearerError::ClientGone(_))),
            "{:?}",
            res.map(|_| ())
        );
    }

    #[tokio::test]
    async fn test_backend_failures_are_not_a_verdict_on_the_token() {
        let (token, jwks) = sign(&claims());
        let broken = jwks.clone();
        let mut keys = MockOauth2KeyProvider::new();
        keys.expect_jwks()
            .returning(|_, _| Err(Oauth2KeyProviderError::Crypto("x".into())));
        assert!(matches!(
            run(&token, keys).await,
            Err(AccessBearerError::Provider(_))
        ));

        // No keys for the domain named by `iss`: the token is bad.
        let mut keys = MockOauth2KeyProvider::new();
        keys.expect_jwks()
            .returning(|_, d| Err(Oauth2KeyProviderError::NotFound(d.into())));
        assert!(matches!(
            run(&token, keys).await,
            Err(AccessBearerError::InvalidToken(_))
        ));

        let mut keys = MockOauth2KeyProvider::new();
        keys.expect_jwks().returning(move |_, _| Ok(broken.clone()));
        keys.expect_is_jti_revoked()
            .returning(|_, _, _| Err(Oauth2KeyProviderError::Crypto("x".into())));
        assert!(matches!(
            run(&token, keys).await,
            Err(AccessBearerError::Provider(_))
        ));
    }

    #[tokio::test]
    async fn test_unknown_issuer_is_rejected_before_any_lookup() {
        let mut other = claims();
        other.iss = "https://evil.example/v4/oauth2/domain-1".into();
        let (token, _) = sign(&other);
        let mut keys = MockOauth2KeyProvider::new();
        keys.expect_jwks().never();
        assert!(matches!(
            run(&token, keys).await,
            Err(AccessBearerError::InvalidToken(_))
        ));
    }

    /// A registered client of `domain-1`, with the given state.
    fn client(
        enabled: bool,
        domain_id: &str,
        grants: Vec<GrantType>,
    ) -> openstack_keystone_core_types::oauth2_client::OAuth2ClientResource {
        openstack_keystone_core_types::oauth2_client::OAuth2ClientResourceBuilder::default()
            .client_id("client-1")
            .provider_id("provider-1")
            .domain_id(domain_id)
            .token_endpoint_auth_method("client_secret_basic")
            .grant_types(grants)
            .enabled(enabled)
            .created_at(0)
            .updated_at(0)
            .build()
            .unwrap()
    }

    /// Run a validly signed token against the given client registration and
    /// mapping; everything before the client lookup succeeds.
    async fn run_with_client(
        registered: Option<openstack_keystone_core_types::oauth2_client::OAuth2ClientResource>,
        mapping: crate::mocks::MockMappingProvider,
    ) -> Result<(), AccessBearerError> {
        let (token, jwks) = sign(&claims());
        let mut keys = MockOauth2KeyProvider::new();
        keys.expect_jwks().returning(move |_, _| Ok(jwks.clone()));
        keys.expect_is_jti_revoked().returning(|_, _, _| Ok(false));
        keys.expect_revoked_jtis()
            .returning(|_, _| Ok(Default::default()));
        let mut clients = crate::mocks::MockOauth2ClientProvider::new();
        clients
            .expect_get_by_client_id()
            .withf(|_, id| id == "client-1")
            .returning(move |_, _| Ok(registered.clone()));
        let mut config = openstack_keystone_config::Config::default();
        config.default.public_endpoint = Some("https://ks.example".parse().unwrap());
        let state = get_mocked_state(
            Some(config),
            Some(
                Provider::mocked_builder()
                    .mock_oauth2_key(keys)
                    .mock_oauth2_client(clients)
                    .mock_mapping(mapping),
            ),
        )
        .await;
        authenticate_access_bearer(&state, &token).await.map(|_| ())
    }

    /// The registration is checked live: an unknown, disabled, foreign or
    /// grant-less client never gets as far as the mapping engine.
    #[tokio::test]
    async fn test_client_that_is_gone_is_refused_before_the_mapping() {
        let cc = vec![GrantType::ClientCredentials];
        for registered in [
            None,
            Some(client(false, "domain-1", cc.clone())),
            Some(client(true, "domain-2", cc.clone())),
            Some(client(true, "domain-1", vec![GrantType::AuthorizationCode])),
        ] {
            let mut mapping = crate::mocks::MockMappingProvider::new();
            mapping.expect_get_ruleset_by_source().never();
            assert!(
                matches!(
                    run_with_client(registered.clone(), mapping).await,
                    Err(AccessBearerError::ClientGone(_))
                ),
                "{registered:?}"
            );
        }
    }

    /// A client whose ruleset was removed (or disabled) stops working at once,
    /// although its token has not expired.
    #[tokio::test]
    async fn test_client_without_a_ruleset_is_refused() {
        let mut mapping = crate::mocks::MockMappingProvider::new();
        mapping
            .expect_get_ruleset_by_source()
            .once()
            .returning(|_, _, _| Ok(None));
        assert!(matches!(
            run_with_client(
                Some(client(true, "domain-1", vec![GrantType::ClientCredentials])),
                mapping
            )
            .await,
            Err(AccessBearerError::ClientGone(_))
        ));
    }

    /// A disabled ruleset, or one that no longer yields an authorization,
    /// ends the token as a removed ruleset does.
    #[tokio::test]
    async fn test_disabled_or_empty_ruleset_is_refused() {
        use openstack_keystone_core_types::mapping::{
            DomainResolutionMode, IdentitySource, MappingRuleSet,
        };
        for enabled in [false, true] {
            let ruleset = MappingRuleSet {
                mapping_id: "m1".into(),
                domain_id: Some("domain-1".into()),
                source: IdentitySource::OAuth2Client {
                    provider_id: "provider-1".into(),
                },
                domain_resolution_mode: DomainResolutionMode::Fixed,
                enabled,
                rules: Vec::new(),
                ruleset_version: 1,
            };
            let mut mapping = crate::mocks::MockMappingProvider::new();
            mapping
                .expect_get_ruleset_by_source()
                .once()
                .returning(move |_, _, _| Ok(Some(ruleset.clone())));
            assert!(
                matches!(
                    run_with_client(
                        Some(client(true, "domain-1", vec![GrantType::ClientCredentials])),
                        mapping
                    )
                    .await,
                    Err(AccessBearerError::ClientGone(_))
                ),
                "enabled: {enabled}"
            );
        }
    }

    fn jwt(payload: &str) -> String {
        format!("h.{}.s", URL_SAFE_NO_PAD.encode(payload))
    }

    #[test]
    fn test_looks_like_access_token_ignores_typ() {
        // The routing is on the payload; `typ` must stay `JWT`.
        let header = URL_SAFE_NO_PAD.encode(r#"{"typ":"JWT","alg":"ES256"}"#);
        let token = format!(
            "{header}.{}.s",
            URL_SAFE_NO_PAD.encode(r#"{"token_use":"access"}"#)
        );
        assert!(looks_like_access_token(&token));
        assert_eq!(
            crate::token::format::detect_format(&token),
            crate::token::format::TokenFormat::Jws,
            "an access token must not be taken for an OAuth2 Keystone token"
        );
        let at_jwt = URL_SAFE_NO_PAD.encode(r#"{"typ":"at+jwt","alg":"ES256"}"#);
        assert_eq!(
            crate::token::format::detect_format(&format!("{at_jwt}.e30.s")),
            crate::token::format::TokenFormat::OAuth2
        );
    }

    #[test]
    fn test_looks_like_access_token() {
        assert!(looks_like_access_token(&jwt(r#"{"token_use":"access"}"#)));
        // Keystone tokens and legacy JWS tokens are not access tokens.
        assert!(!looks_like_access_token(&jwt(
            r#"{"token_use":"keystone"}"#
        )));
        assert!(!looks_like_access_token(&jwt(r#"{"sub":"x"}"#)));
        assert!(!looks_like_access_token(&jwt(r#"{"token_use":1}"#)));
        assert!(!looks_like_access_token("gAAAAABk"));
        assert!(!looks_like_access_token("a.b"));
        assert!(!looks_like_access_token("a.!!!.c"));
    }

    /// Present an external assertion exchange token to the API.
    async fn run_external(
        setup: External,
        token_claims: &OpenStackAccessTokenClaims,
    ) -> Result<(ValidatedSecurityContext, Option<Confirmation>), AccessBearerError> {
        let (token, jwks) = sign(token_claims);
        let mut keys = MockOauth2KeyProvider::new();
        keys.expect_jwks().returning(move |_, _| Ok(jwks.clone()));
        keys.expect_is_jti_revoked().returning(|_, _, _| Ok(false));
        let mut config = openstack_keystone_config::Config::default();
        config.default.public_endpoint = Some("https://ks.example".parse().unwrap());
        let state = get_mocked_state(
            Some(config),
            Some(external_provider(setup, exchange_client()).mock_oauth2_key(keys)),
        )
        .await;
        authenticate_access_bearer(&state, &token).await
    }

    #[tokio::test]
    async fn test_external_exchange_token_is_accepted() {
        let mut token_claims = external_claims();
        // Roles the rule does not assign.
        if let OpenStackScope::Project { roles, .. } = &mut token_claims.openstack_context.scope {
            roles[0].id = "admin".into();
            roles[0].name = Some("admin".into());
        }
        token_claims.openstack_context.roles = vec!["admin".into()];
        let (vsc, cnf) = run_external(External::default(), &token_claims)
            .await
            .unwrap();
        assert!(cnf.is_none());
        let ctx = vsc.inner();
        assert!(matches!(
            ctx.authentication_context(),
            AuthenticationContext::Mapping(mc) if mc.virtual_user_id == "u1"
        ));
        let authz = ctx.authorization().unwrap();
        let names: Vec<_> = authz
            .effective_roles()
            .unwrap()
            .iter()
            .filter_map(|r| r.name.as_deref())
            .collect();
        // The rule's role, not the one in the token.
        assert_eq!(names, ["member"]);
        assert_eq!(
            ctx.expires_at().map(|e| e.timestamp()),
            Some(token_claims.exp)
        );
    }

    #[tokio::test]
    async fn test_external_exchange_token_ends_with_its_chain() {
        for setup in [
            External {
                idp_id: None,
                ..Default::default()
            },
            External {
                ruleset_version: 8,
                ..Default::default()
            },
            External {
                user_enabled: false,
                ..Default::default()
            },
            External {
                role_exists: false,
                ..Default::default()
            },
        ] {
            let res = run_external(setup, &external_claims()).await.map(|_| ());
            assert!(
                matches!(res, Err(AccessBearerError::ClientGone(_))),
                "{res:?}"
            );
        }
        // Without its chain the token cannot be checked.
        let mut token_claims = external_claims();
        token_claims.exchange_chain = None;
        let res = run_external(External::default(), &token_claims)
            .await
            .map(|_| ());
        assert!(
            matches!(res, Err(AccessBearerError::ClientGone(_))),
            "{res:?}"
        );
    }
}
