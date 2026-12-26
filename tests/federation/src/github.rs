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
#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]
use std::env;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};

use eyre::{OptionExt, Report, ensure};
use jsonwebtoken::jwk::JwkSet;
use reqwest::Client;
use serde::Deserialize;
use serde_json::Value;
use tracing_test::traced_test;
use uuid::Uuid;

use openstack_keystone_api_types::federation::*;
use openstack_keystone_api_types::v4::mapping::*;
use openstack_keystone_api_types::v4::user::*;

mod exchange_utils;
mod keystone_utils;

use exchange_utils::*;
use keystone_utils::*;

/// Response from GitHub's OIDC token endpoint.
#[derive(Deserialize)]
struct IdpTokenResponse {
    value: String,
}

/// A GitHub JWT for `audience`, or `None` to skip the test.
///
/// Fork pull requests get no `id-token`, so skipping is the default. Where a
/// token is expected, `REQUIRE_GITHUB_JWT=1` turns a missing one into a
/// failure, so a lost `id-token: write` does not pass as success.
async fn jwt_or_skip(audience: &str) -> Option<String> {
    let jwt = fetch_jwt(audience).await;
    if jwt.is_none() {
        assert!(
            env::var("REQUIRE_GITHUB_JWT").as_deref() != Ok("1"),
            "REQUIRE_GITHUB_JWT=1 but no GitHub JWT is available"
        );
        eprintln!("Skipping: no GitHub JWT available");
    }
    jwt
}

/// Fetch a JWT for `audience` from the Actions OIDC API.
async fn fetch_jwt(audience: &str) -> Option<String> {
    let request_token = match env::var("ACTIONS_ID_TOKEN_REQUEST_TOKEN") {
        Ok(t) if !t.is_empty() => t,
        _ => return None,
    };
    let request_url = match env::var("ACTIONS_ID_TOKEN_REQUEST_URL") {
        Ok(u) if !u.is_empty() => u,
        _ => return None,
    };

    let resp = crate::keystone_utils::http_client()
        .get(&request_url)
        .query(&[("audience", audience)])
        .header("Authorization", format!("bearer {request_token}"))
        .send()
        .await
        .ok()?;
    let body = resp.json::<IdpTokenResponse>().await.ok()?;
    Some(body.value)
}

pub async fn setup_github_idp<T: AsRef<str>>(
    token: T,
    _user: &User,
) -> Result<(IdentityProvider, MappingRuleSet), Report> {
    let config = get_config();

    let idp = create_idp(
        config,
        token.as_ref(),
        IdentityProviderCreateRequest {
            identity_provider: IdentityProviderCreateBuilder::default()
                .name("github")
                .enabled(true)
                .domain_id("default")
                .default_mapping_name("github")
                .bound_issuer("https://token.actions.githubusercontent.com")
                .jwks_url("https://token.actions.githubusercontent.com/.well-known/jwks")
                .build()?,
        },
    )
    .await?;

    let ruleset = create_ruleset(
        config,
        token.as_ref(),
        MappingRuleSetCreateRequest {
            mapping: MappingRuleSetCreate {
                mapping_id: Some("github".into()),
                domain_id: Some("default".into()),
                source: IdentitySource::Federation {
                    idp_id: idp.id.clone(),
                },
                domain_resolution_mode: DomainResolutionMode::Fixed,
                enabled: true,
                rules: vec![MappingRule {
                    name: "github".into(),
                    description: None,
                    r#match: MatchCriteria::AllOf(Vec::new()),
                    identity: IdentityBinding {
                        identity_mode: Some(IdentityMode::Local),
                        user_name: "${claims.actor}".into(),
                        user_id: None,
                        user_domain_id: None,
                        is_system: false,
                    },
                    authorizations: Vec::new(),
                    groups: Vec::new(),
                }],
            },
        },
    )
    .await?;

    Ok((idp, ruleset))
}

#[tokio::test]
#[traced_test]
async fn test_login_jwt() {
    let direct = env::var("GITHUB_JWT").ok().filter(|jwt| !jwt.is_empty());
    let jwt = match direct {
        Some(jwt) => jwt,
        None => {
            let audience = env::var("ACTIONS_ID_TOKEN_AUDIENCE")
                .unwrap_or_else(|_| "https://github.com".to_string());
            let Some(jwt) = jwt_or_skip(&audience).await else {
                return;
            };
            jwt
        }
    };

    let config = get_config();
    let token = auth(config).await;
    let user = ensure_user(&token, "jwt_user", "default").await.unwrap();
    let (idp, _ruleset) = setup_github_idp(&token, &user).await.unwrap();

    let _auth_rsp = auth_jwt(config, jwt, idp.id, idp.default_mapping_name.unwrap())
        .await
        .unwrap();
}

const GITHUB_ISSUER: &str = "https://token.actions.githubusercontent.com";

/// Claims of our own token, read unverified to build the fixture.
fn unverified_claims(jwt: &str) -> Result<Value, Report> {
    let payload = jwt.split('.').nth(1).ok_or_eyre("JWT has no payload")?;
    Ok(serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload)?)?)
}

async fn exchange_github_jwt(
    client: &Client,
    token_endpoint: &str,
    credentials: (&str, &str),
    subject_token: &str,
) -> Result<(reqwest::StatusCode, Value), Report> {
    let response = client
        .post(token_endpoint)
        .form(&[
            ("grant_type", TOKEN_EXCHANGE_GRANT),
            ("subject_token_type", JWT_TOKEN_TYPE),
            ("subject_token", subject_token),
            ("client_id", credentials.0),
            ("client_secret", credentials.1),
        ])
        .send()
        .await?;
    let status = response.status();
    Ok((status, response.json().await?))
}

/// Trust GitHub in `domain_id`, map jobs of `repository` to a domain reader,
/// and create a client that may exchange.
async fn setup_github_exchange(
    config: &TestConfig,
    system: &str,
    domain_id: &str,
    repository: &str,
) -> Result<ExchangeClient, Report> {
    create_idp(
        config,
        system,
        IdentityProviderCreateRequest {
            identity_provider: IdentityProviderCreateBuilder::default()
                .name(format!("github-{}", Uuid::new_v4().simple()))
                .enabled(true)
                .domain_id(domain_id)
                .bound_issuer(GITHUB_ISSUER)
                .jwks_url(format!("{GITHUB_ISSUER}/.well-known/jwks"))
                .build()?,
        },
    )
    .await?;
    let reader = reader_role(&config.client, config.keystone_url.as_str(), system).await?;
    create_ruleset(
        config,
        system,
        MappingRuleSetCreateRequest {
            mapping: MappingRuleSetCreate {
                mapping_id: Some(format!("github-{}", Uuid::new_v4().simple())),
                domain_id: Some(domain_id.to_string()),
                source: IdentitySource::TokenExchange {
                    issuer: GITHUB_ISSUER.into(),
                },
                domain_resolution_mode: DomainResolutionMode::Fixed,
                enabled: true,
                rules: vec![MappingRule {
                    name: "repository".into(),
                    description: None,
                    r#match: MatchCriteria::AllOf(vec![MatchCondition::Condition(
                        ClaimCondition::Equals {
                            claim: "repository".into(),
                            value: repository.into(),
                        },
                    )]),
                    identity: IdentityBinding {
                        identity_mode: Some(IdentityMode::Ephemeral),
                        user_name: "${claims.actor}".into(),
                        user_id: None,
                        user_domain_id: None,
                        is_system: false,
                    },
                    authorizations: vec![Authorization::Domain {
                        domain_id: domain_id.to_string(),
                        roles: vec![reader],
                    }],
                    groups: Vec::new(),
                }],
            },
        },
    )
    .await?;
    create_exchange_client(
        &config.client,
        config.keystone_url.as_str(),
        system,
        domain_id,
        &[TOKEN_EXCHANGE_GRANT],
    )
    .await
}

/// The body of the exchange scenario, inside an already created domain.
async fn run_github_exchange(config: &TestConfig, domain_id: &str) -> Result<(), Report> {
    let client = &config.client;
    let keystone_url = config.keystone_url.as_str();
    let discovery = wait_for_discovery(client, keystone_url, domain_id).await?;
    let system = authenticate_keystone(
        client,
        keystone_url,
        serde_json::json!({"system": {"all": true}}),
    )
    .await?;
    let Some(jwt) = jwt_or_skip(&discovery.token_endpoint).await else {
        return Ok(());
    };
    let github = unverified_claims(&jwt)?;
    let repository = github["repository"]
        .as_str()
        .ok_or_eyre("GitHub JWT has no repository claim")?;
    // External assertions are refused beyond 300 seconds of lifetime.
    ensure!(
        github["exp"]
            .as_i64()
            .zip(github["iat"].as_i64())
            .is_some_and(|(exp, iat)| exp - iat <= 300),
        "GitHub JWT lives longer than the external assertion profile allows"
    );

    let ExchangeClient {
        client_id: id,
        secret,
        ..
    } = setup_github_exchange(config, &system, domain_id, repository).await?;
    let ExchangeClient {
        client_id: other_id,
        secret: other_secret,
        ..
    } = create_exchange_client(
        client,
        keystone_url,
        &system,
        domain_id,
        &["client_credentials"],
    )
    .await?;

    // Negative cases first: none of them consumes the assertion's `jti`.
    let (status, body) = exchange_github_jwt(
        client,
        &discovery.token_endpoint,
        (&other_id, &other_secret),
        &jwt,
    )
    .await?;
    ensure!(
        !status.is_success() && body["error"] == "unauthorized_client",
        "a client without the grant was not refused: {status} {body}"
    );
    let wrong_audience = jwt_or_skip(GITHUB_ISSUER)
        .await
        .ok_or_eyre("no second GitHub JWT")?;
    let (status, body) = exchange_github_jwt(
        client,
        &discovery.token_endpoint,
        (&id, &secret),
        &wrong_audience,
    )
    .await?;
    ensure!(
        body["error"] == "invalid_grant",
        "a JWT for another audience was not refused: {status} {body}"
    );

    let (status, body) =
        exchange_github_jwt(client, &discovery.token_endpoint, (&id, &secret), &jwt).await?;
    ensure!(status.is_success(), "exchange failed: {status} {body}");
    let access_token = body["access_token"]
        .as_str()
        .ok_or_eyre("no access_token")?;
    let jwks: JwkSet = client
        .get(&discovery.jwks_uri)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    openstack_keystone_jwt_crypto::install()?;
    let claims = verify_keystone_access_token(access_token, &jwks, &discovery.issuer)?;
    ensure!(claims["client_id"] == id.as_str(), "unexpected client_id");
    ensure!(
        claims["sub"]
            .as_str()
            .is_some_and(|sub| !sub.is_empty() && github["sub"] != sub),
        "sub is not a Keystone identity"
    );
    // A 128-bit hash, so it may only fit a float.
    ensure!(
        claims["keystone_ruleset_version"]
            .as_f64()
            .is_some_and(|v| v > 0.0),
        "the access token has no ruleset version"
    );
    ensure!(
        claims["user_name"] == github["actor"],
        "unexpected mapped user_name"
    );
    ensure!(
        claims["amr"] == serde_json::json!(["external_jwt"]),
        "unexpected amr"
    );
    ensure!(
        claims["exp"].as_i64() <= github["exp"].as_i64(),
        "the access token outlives the GitHub JWT"
    );
    let introspection = introspect(
        client,
        keystone_url,
        domain_id,
        (&id, &secret),
        access_token,
    )
    .await?;
    ensure!(
        introspection["active"] == true,
        "the exchanged token is not active: {introspection}"
    );
    ensure_keystone_api_accepts(client, keystone_url, access_token).await?;
    Ok(())
}

/// A domain whose ruleset names another repository refuses this job's JWT.
async fn run_other_repository(config: &TestConfig, domain_id: &str) -> Result<(), Report> {
    let client = &config.client;
    let keystone_url = config.keystone_url.as_str();
    let discovery = wait_for_discovery(client, keystone_url, domain_id).await?;
    let Some(jwt) = jwt_or_skip(&discovery.token_endpoint).await else {
        return Ok(());
    };
    let repository = unverified_claims(&jwt)?["repository"]
        .as_str()
        .ok_or_eyre("GitHub JWT has no repository claim")?
        .to_string();
    let system = authenticate_keystone(
        client,
        keystone_url,
        serde_json::json!({"system": {"all": true}}),
    )
    .await?;
    let exchange =
        setup_github_exchange(config, &system, domain_id, &format!("{repository}-other")).await?;
    let (status, body) = exchange_github_jwt(
        client,
        &discovery.token_endpoint,
        (&exchange.client_id, &exchange.secret),
        &jwt,
    )
    .await?;
    ensure!(
        body["error"] == "invalid_grant",
        "a JWT of an unmapped repository was not refused: {status} {body}"
    );
    Ok(())
}

/// A real GitHub Actions JWT is exchanged for a Keystone access token. Runs
/// only where Actions issues an `id-token`, which fork pull requests do not.
#[tokio::test]
#[traced_test]
async fn test_jwt_token_exchange() -> Result<(), Report> {
    // A client of its own: a shared one does not survive across the runtimes
    // of parallel tests.
    let config = TestConfig {
        client: http_client(),
        keystone_url: get_config().keystone_url.clone(),
    };
    let client = &config.client;
    let admin = auth(&config).await;
    let domain_id = create_op_domain(client, &config.keystone_url, &admin).await?;
    let result = run_github_exchange(&config, &domain_id).await;
    let cleanup = cleanup_op_domain(client, &config.keystone_url, &admin, &domain_id).await;
    result?;
    cleanup?;

    let other = create_op_domain(client, &config.keystone_url, &admin).await?;
    let result = run_other_repository(&config, &other).await;
    let cleanup = cleanup_op_domain(client, &config.keystone_url, &admin, &other).await;
    result?;
    cleanup
}
