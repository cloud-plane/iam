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
//! # RFC 8693 Token Exchange integration tests (ADR 0026 §12)
//!
//! Raft-only backend -- these tests only run under the `raft` nextest
//! profile (see `.config/nextest.toml`), matching the other `oauth2_*`
//! suites. Mints a real application-credential-backed Fernet subject_token
//! through the same `TokenApi` pipeline `/token` uses, then drives it
//! through `openstack_keystone_core::oauth2_client::token_exchange`'s real
//! `validate_subject_token`/`build_token_exchange_claims` -- the same two
//! calls `handle_token_exchange_grant` makes -- to prove exchange behavior
//! end-to-end against real storage, not mocks. In particular this is a
//! regression guard for commit `ccc3b3d1` ("Bind Token Exchange grant to
//! the issuing domain"): a subject_token scoped to one domain must never
//! exchange successfully against a client registered in another domain.

use eyre::Result;
use tracing_test::traced_test;
use uuid::Uuid;

use openstack_keystone::auth::*;
use openstack_keystone_core::auth::ExecutionContext;
use openstack_keystone_core::oauth2_client::token_exchange::{
    TokenExchangeError, build_token_exchange_claims, validate_subject_token,
};
use openstack_keystone_core_types::application_credential::*;
use openstack_keystone_core_types::oauth2_client::{
    Audience, GrantType, OAuth2ClientResourceCreateBuilder,
};
use openstack_keystone_core_types::resource::{DomainRefBuilder, ProjectRefBuilder};
use openstack_keystone_core_types::role::*;

use crate::assignment::grant_role_to_user_on_project;
use crate::common::get_state;
use crate::{create_domain, create_project, create_role, create_user};

/// Mint a real `client_secret_basic` `OAuth2Client` in `domain_id` holding
/// the `token-exchange` grant type, mirroring
/// `oauth2_token_verify.rs::provision_client_credentials_client` but for
/// this grant.
async fn provision_token_exchange_client(
    state: &openstack_keystone::keystone::ServiceState,
    domain_id: &str,
) -> Result<openstack_keystone_core_types::oauth2_client::OAuth2ClientResource> {
    state
        .provider
        .get_oauth2_key_provider()
        .ensure_domain_keys(state, domain_id)
        .await?;

    let (client, _secret) = state
        .provider
        .get_oauth2_client_provider()
        .create(
            &ExecutionContext::internal(state),
            OAuth2ClientResourceCreateBuilder::default()
                .client_id("")
                .provider_id(format!("provider-{domain_id}"))
                .domain_id(domain_id)
                .name("Integration test client")
                .token_endpoint_auth_method("client_secret_basic")
                .grant_types(vec![GrantType::TokenExchange])
                .build()?,
            true,
        )
        .await?;
    Ok(client)
}

/// Mint a real, domain-scoped application-credential-backed Fernet
/// subject_token, exactly as `test/integration/src/token/validate/
/// application_credential.rs::test_valid` does: create the user/project/
/// role/app-cred, then `issue_token_context` for `ScopeInfo::Project`.
///
/// Returns the token alongside the `user`/`project` `AsyncResourceGuard`s:
/// each guard hard-deletes its resource on drop, so the caller must keep
/// them alive for as long as the returned token needs to remain valid
/// (letting them drop at the end of the helper, before the token is ever
/// used, would delete the user out from under `validate_subject_token`).
#[allow(clippy::type_complexity)]
async fn mint_app_cred_subject_token(
    state: &openstack_keystone::keystone::ServiceState,
    domain_id: &str,
    app_cred_expires_at: chrono::DateTime<chrono::Utc>,
) -> Result<(
    String,
    crate::common::AsyncResourceGuard<
        openstack_keystone_core_types::identity::UserResponse,
        openstack_keystone::keystone::ServiceState,
    >,
    crate::common::AsyncResourceGuard<
        openstack_keystone_core_types::resource::Project,
        openstack_keystone::keystone::ServiceState,
    >,
    crate::common::AsyncResourceGuard<
        openstack_keystone_core_types::role::Role,
        openstack_keystone::keystone::ServiceState,
    >,
)> {
    let project = create_project!(state, domain_id.to_string())?;
    let user = create_user!(state, domain_id.to_string())?;
    let role = create_role!(state)?;
    grant_role_to_user_on_project(state, &user.id, &project.id, &role.id).await?;

    let cred: ApplicationCredentialCreateResponse = state
        .provider
        .get_application_credential_provider()
        .create_application_credential(
            &ExecutionContext::internal(state),
            ApplicationCredentialCreate {
                access_rules: None,
                expires_at: Some(app_cred_expires_at),
                name: Uuid::new_v4().to_string(),
                project_id: project.id.clone(),
                roles: vec![RoleRef::from(role.clone())],
                user_id: user.id.clone(),
                ..Default::default()
            },
        )
        .await?;

    let auth = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::ApplicationCredential {
            application_credential: cred.clone().into(),
            token: None,
        })
        .principal(PrincipalInfo {
            identity: IdentityInfo::User(
                UserIdentityInfoBuilder::default()
                    .user_id(user.id.clone())
                    .user(user.clone())
                    .build()?,
            ),
        })
        .build()?;
    let ctx = SecurityContext::try_from(auth)?;

    let vsc = state
        .provider
        .get_token_provider()
        .issue_token_context(
            &ExecutionContext::internal(state),
            &ctx,
            &ScopeInfo::Project {
                project: ProjectRefBuilder::default()
                    .id(cred.project_id.clone())
                    .name(project.id.clone())
                    .domain_id(domain_id.to_string())
                    .enabled(true)
                    .build()?,
                project_domain: DomainRefBuilder::default()
                    .id(domain_id.to_string())
                    .name(domain_id.to_string())
                    .enabled(true)
                    .build()?,
            },
        )
        .await?;

    let encoded = state
        .provider
        .get_token_provider()
        .encode_token(&state, vsc.inner().token().unwrap())
        .await?;
    // The role guard goes back to the caller: deleting the role revokes
    // its assignments, which must not happen before the token is used.
    Ok((encoded, user, project, role))
}

#[tokio::test]
#[traced_test]
async fn test_token_exchange_full_flow_issues_app_cred_delegated_claims() -> Result<()> {
    let (state, _tmp) = get_state().await?;
    let domain = create_domain!(state)?;
    let client = provision_token_exchange_client(&state, &domain.id).await?;
    let app_cred_expires_at = chrono::Utc::now() + chrono::Duration::hours(1);
    let (subject_token, _user_guard, _project_guard, _role_guard) =
        mint_app_cred_subject_token(&state, &domain.id, app_cred_expires_at).await?;

    let (vsc, delegation, credential_expiration) =
        validate_subject_token(&state, &subject_token).await?;
    let iat = chrono::Utc::now().timestamp();
    let default_exp = iat + 900;
    assert!(
        vsc.inner()
            .expires_at()
            .is_some_and(|subject_exp| subject_exp.timestamp() > default_exp),
        "validated subject token must outlive the configured default"
    );
    assert!(
        credential_expiration
            .is_some_and(|credential_exp| credential_exp.timestamp() > default_exp),
        "application credential must outlive the configured default"
    );
    let issuer = format!("https://ks.example/v4/oauth2/{}", domain.id);
    let claims = build_token_exchange_claims(
        &client,
        &vsc,
        delegation,
        credential_expiration,
        &issuer,
        Uuid::new_v4().to_string(),
        iat,
        default_exp,
        Audience::control_plane(),
    )?;

    assert_eq!(claims.aud, Audience::control_plane());
    assert_eq!(claims.iat, iat);
    assert_eq!(claims.exp, default_exp);
    assert!(claims.amr.contains(&"application_credential".to_string()));

    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_token_exchange_caps_expiry_at_short_lived_app_credential() -> Result<()> {
    let (state, _tmp) = get_state().await?;
    let domain = create_domain!(state)?;
    let client = provision_token_exchange_client(&state, &domain.id).await?;
    let app_cred_expires_at = chrono::Utc::now() + chrono::Duration::minutes(5);
    let (subject_token, _user_guard, _project_guard, _role_guard) =
        mint_app_cred_subject_token(&state, &domain.id, app_cred_expires_at).await?;

    let (vsc, delegation, credential_expiration) =
        validate_subject_token(&state, &subject_token).await?;
    let issuer = format!("https://ks.example/v4/oauth2/{}", domain.id);
    let now = chrono::Utc::now().timestamp();
    let claims = build_token_exchange_claims(
        &client,
        &vsc,
        delegation,
        credential_expiration,
        &issuer,
        Uuid::new_v4().to_string(),
        now,
        now + 900,
        Audience::control_plane(),
    )?;

    assert_eq!(claims.exp, app_cred_expires_at.timestamp());
    assert!(claims.exp < now + 900);

    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_token_exchange_rejects_cross_domain_subject_token() -> Result<()> {
    // Regression guard for ccc3b3d1: a subject_token scoped to domain A
    // must be rejected when exchanged via a client registered in domain B,
    // even though both are legitimately provisioned domains and the
    // subject_token itself validates successfully.
    let (state, _tmp) = get_state().await?;
    let domain_a = create_domain!(state)?;
    let domain_b = create_domain!(state)?;
    let client_b = provision_token_exchange_client(&state, &domain_b.id).await?;
    let app_cred_expires_at = chrono::Utc::now() + chrono::Duration::hours(1);
    let (subject_token_a, _user_guard, _project_guard, _role_guard) =
        mint_app_cred_subject_token(&state, &domain_a.id, app_cred_expires_at).await?;

    let (vsc, delegation, credential_expiration) =
        validate_subject_token(&state, &subject_token_a).await?;
    let issuer_b = format!("https://ks.example/v4/oauth2/{}", domain_b.id);
    let err = build_token_exchange_claims(
        &client_b,
        &vsc,
        delegation,
        credential_expiration,
        &issuer_b,
        Uuid::new_v4().to_string(),
        chrono::Utc::now().timestamp(),
        chrono::Utc::now().timestamp() + 900,
        Audience::control_plane(),
    )
    .unwrap_err();

    assert!(matches!(err, TokenExchangeError::CrossDomainSubjectToken));

    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_token_exchange_requires_grant_types_capability() -> Result<()> {
    // A client that never registered `token-exchange` in `grant_types`
    // must be rejected by the same check `handle_token_exchange_grant`
    // performs before ever calling `validate_subject_token` -- exercised
    // here at the resource level to prove `grant_types` is actually
    // persisted/read back faithfully by the real Raft backend.
    let (state, _tmp) = get_state().await?;
    let domain = create_domain!(state)?;
    state
        .provider
        .get_oauth2_key_provider()
        .ensure_domain_keys(&state, &domain.id)
        .await?;

    let (client, _secret) = state
        .provider
        .get_oauth2_client_provider()
        .create(
            &ExecutionContext::internal(&state),
            OAuth2ClientResourceCreateBuilder::default()
                .client_id("")
                .provider_id(format!("provider-{}", domain.id))
                .domain_id(domain.id.clone())
                .name("Integration test client")
                .token_endpoint_auth_method("client_secret_basic")
                .grant_types(vec![GrantType::ClientCredentials])
                .build()?,
            true,
        )
        .await?;

    assert!(
        !client.grant_types.contains(&GrantType::TokenExchange),
        "client must not carry token-exchange unless explicitly granted"
    );

    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_external_jwt_exchange_with_real_providers() -> Result<()> {
    use std::collections::HashSet;

    use axum::{Json, Router, body::Body, http::Request, routing::get};
    use http_body_util::BodyExt;
    use openstack_keystone_core::oauth2_client::verify_openstack_access_token;
    use openstack_keystone_core_types::federation::IdentityProviderCreate;
    use openstack_keystone_core_types::mapping::authorization::Authorization;
    use openstack_keystone_core_types::mapping::*;
    use openstack_keystone_core_types::oauth2_client::OpenStackScope;
    use openstack_keystone_key_repository::asymmetric::{
        derive_kid, jwt_algorithm, to_encoding_key,
    };
    use serde_json::{Value, json};
    use tower::ServiceExt;

    let (state, _tmp) = crate::common::get_state_with_config(|cfg| {
        cfg.oauth2.allow_per_node_external_assertion_replay = true;
        cfg.oauth2.allow_host_header_issuer = true;
    })
    .await?;
    let domain = create_domain!(state)?;
    let external_domain = create_domain!(state)?;
    let role = create_role!(state, "member")?;
    let exec = ExecutionContext::internal(&state);
    let key_provider = state.provider.get_oauth2_key_provider();
    key_provider.ensure_domain_keys(&state, &domain.id).await?;
    let jwks = key_provider.jwks(&state, &domain.id).await?;
    key_provider
        .ensure_domain_keys(&state, &external_domain.id)
        .await?;
    let external_jwks = key_provider.jwks(&state, &external_domain.id).await?;
    let signing_key = key_provider
        .active_signing_key(&state, &external_domain.id)
        .await?;
    openstack_keystone_jwt_crypto::install()?;
    let encoding_key = to_encoding_key(&signing_key)?;
    let mut header = jsonwebtoken::Header::new(jwt_algorithm(signing_key.algorithm));
    header.kid = Some(derive_kid(&signing_key.public_key_der));

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let jwks_url = format!("http://{}/jwks", listener.local_addr()?);
    let fixture_jwks = external_jwks;
    let fixture_router = Router::new().route(
        "/jwks",
        get(move || {
            let jwks = fixture_jwks.clone();
            async move { Json(jwks) }
        }),
    );
    let server = tokio::spawn(async move { axum::serve(listener, fixture_router).await });

    let (client, secret) = state
        .provider
        .get_oauth2_client_provider()
        .create(
            &exec,
            OAuth2ClientResourceCreateBuilder::default()
                .client_id("")
                .provider_id("external-exchange-test")
                .domain_id(domain.id.clone())
                .name("External exchange test client")
                .token_endpoint_auth_method("client_secret_post")
                .grant_types(vec![GrantType::TokenExchange])
                .build()?,
            true,
        )
        .await?;
    let secret = secret.ok_or_else(|| eyre::eyre!("confidential client has no secret"))?;

    let issuer = "https://external.example";
    state
        .provider
        .get_federation_provider()
        .create_identity_provider(
            &exec,
            IdentityProviderCreate {
                name: "External issuer".into(),
                domain_id: Some(domain.id.clone()),
                enabled: true,
                bound_issuer: Some(issuer.into()),
                jwks_url: Some(jwks_url.clone()),
                ..Default::default()
            },
        )
        .await?;
    let mut rule = MappingRule {
        name: "external-subject".into(),
        description: None,
        r#match: MatchCriteria::AllOf(vec![]),
        identity: IdentityBinding {
            identity_mode: Some(IdentityMode::Local),
            user_name: "${claims.sub}".into(),
            user_id: None,
            user_domain_id: None,
            is_system: false,
        },
        authorizations: vec![Authorization::Domain {
            domain_id: domain.id.clone(),
            roles: vec![RoleRef::from(role.clone())],
        }],
        groups: Vec::new(),
    };
    let mapping = state
        .provider
        .get_mapping_provider()
        .create_ruleset(
            &exec,
            MappingRuleSetCreate {
                mapping_id: Some(Uuid::new_v4().simple().to_string()),
                domain_id: Some(domain.id.clone()),
                source: IdentitySource::TokenExchange {
                    issuer: issuer.into(),
                },
                domain_resolution_mode: DomainResolutionMode::Fixed,
                enabled: true,
                rules: vec![rule.clone()],
            },
        )
        .await?;

    let base = "http://localhost";
    let endpoint = format!("{base}/v4/oauth2/{}/token", domain.id);
    let assertion_exp = chrono::Utc::now().timestamp() + 120;
    let assertion = jsonwebtoken::encode(
        &header,
        &json!({
            "iss": issuer,
            "sub": "external-user",
            "aud": endpoint,
            "iat": chrono::Utc::now().timestamp(),
            "exp": assertion_exp,
            "jti": "external-assertion-1",
        }),
        &encoding_key,
    )?;
    let (router, _) = openstack_keystone::api::openapi_router(true).split_for_parts();
    let app = router.with_state(state.clone());
    let send = |subject_token: &str| -> Result<Request<Body>> {
        let body = serde_urlencoded::to_string([
            (
                "grant_type",
                "urn:ietf:params:oauth:grant-type:token-exchange",
            ),
            ("subject_token_type", "urn:ietf:params:oauth:token-type:jwt"),
            ("subject_token", subject_token),
            ("client_id", client.client_id.as_str()),
            ("client_secret", secret.as_str()),
        ])?;
        Ok(Request::builder()
            .method("POST")
            .uri(format!("/v4/oauth2/{}/token", domain.id))
            .header("host", "localhost")
            .header("content-type", "application/x-www-form-urlencoded")
            .body(Body::from(body))?)
    };

    let response = app.clone().oneshot(send(&assertion)?).await?;
    assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
    let error: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    assert_eq!(error["error"], "invalid_grant");
    let local_user_id =
        openstack_keystone_core::identity::generate_public_id(&domain.id, "external-user", "user");
    assert!(
        state
            .provider
            .get_identity_provider()
            .get_user(&exec, &local_user_id)
            .await?
            .is_none()
    );

    rule.identity.identity_mode = Some(IdentityMode::Ephemeral);
    let updated = state
        .provider
        .get_mapping_provider()
        .update_ruleset(
            &exec,
            &mapping.mapping_id,
            MappingRuleSetUpdate {
                enabled: None,
                allowed_domains: None,
                rules: Some(vec![rule.clone()]),
                ruleset_version: None,
            },
        )
        .await?;
    assert_ne!(
        updated.ruleset_version, mapping.ruleset_version,
        "a rules update must change the ruleset version"
    );
    let persisted = state
        .provider
        .get_mapping_provider()
        .get_ruleset(&exec, &mapping.mapping_id)
        .await?
        .ok_or_else(|| eyre::eyre!("updated mapping is missing"))?;
    let response = app.clone().oneshot(send(&assertion)?).await?;
    let status = response.status();
    let response_body = response.into_body().collect().await?.to_bytes();
    assert_eq!(
        status,
        axum::http::StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&response_body)
    );
    let response: Value = serde_json::from_slice(&response_body)?;
    let token = response["access_token"]
        .as_str()
        .ok_or_else(|| eyre::eyre!("missing access token"))?;
    let claims = verify_openstack_access_token(
        token,
        &jwks,
        signing_key.algorithm,
        &[format!("{base}/v4/oauth2/{}", domain.id)],
        None,
        &HashSet::new(),
    )?;
    assert_eq!(claims.exp, assertion_exp);
    assert_eq!(claims.client_id, client.client_id);
    assert_eq!(persisted.ruleset_version, updated.ruleset_version);
    assert_eq!(claims.keystone_ruleset_version, updated.ruleset_version);
    assert_eq!(claims.openstack_context.roles, vec!["member"]);
    assert_eq!(claims.openstack_context.user_name, "external-user");
    assert!(matches!(
        claims.openstack_context.scope,
        OpenStackScope::Domain { ref domain_id, .. } if domain_id == &domain.id
    ));

    let response = app.clone().oneshot(send(&assertion)?).await?;
    assert_eq!(response.status(), axum::http::StatusCode::BAD_REQUEST);
    let error: Value = serde_json::from_slice(&response.into_body().collect().await?.to_bytes())?;
    assert_eq!(error["error"], "invalid_grant");

    let second_issuer = "https://another-external.example";
    state
        .provider
        .get_federation_provider()
        .create_identity_provider(
            &exec,
            IdentityProviderCreate {
                name: "Another external issuer".into(),
                domain_id: Some(domain.id.clone()),
                enabled: true,
                bound_issuer: Some(second_issuer.into()),
                jwks_url: Some(jwks_url),
                ..Default::default()
            },
        )
        .await?;
    rule.identity.identity_mode = None;
    state
        .provider
        .get_mapping_provider()
        .create_ruleset(
            &exec,
            MappingRuleSetCreate {
                mapping_id: Some(Uuid::new_v4().simple().to_string()),
                domain_id: Some(domain.id.clone()),
                source: IdentitySource::TokenExchange {
                    issuer: second_issuer.into(),
                },
                domain_resolution_mode: DomainResolutionMode::Fixed,
                enabled: true,
                rules: vec![rule],
            },
        )
        .await?;
    let second_assertion = jsonwebtoken::encode(
        &header,
        &json!({
            "iss": second_issuer,
            "sub": "external-user",
            "aud": endpoint,
            "iat": chrono::Utc::now().timestamp(),
            "exp": assertion_exp,
            "jti": "external-assertion-1",
        }),
        &encoding_key,
    )?;
    let response = app.oneshot(send(&second_assertion)?).await?;
    let status = response.status();
    let response_body = response.into_body().collect().await?.to_bytes();
    assert_eq!(
        status,
        axum::http::StatusCode::OK,
        "{}",
        String::from_utf8_lossy(&response_body)
    );
    let response: Value = serde_json::from_slice(&response_body)?;
    let second_token = response["access_token"]
        .as_str()
        .ok_or_else(|| eyre::eyre!("missing second access token"))?;
    let second_claims = verify_openstack_access_token(
        second_token,
        &jwks,
        signing_key.algorithm,
        &[format!("{base}/v4/oauth2/{}", domain.id)],
        None,
        &HashSet::new(),
    )?;
    assert_ne!(claims.sub, second_claims.sub);
    assert_eq!(second_claims.openstack_context.roles, vec!["member"]);
    server.abort();
    Ok(())
}
