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

//! Exercises the live Keycloak-to-Keystone external JWT exchange pipeline.

use std::{collections::HashMap, env, time::Duration};

use ::keycloak::KeycloakAdmin;
use ::keycloak::types::{
    ClientRepresentation, CredentialRepresentation, ProtocolMapperRepresentation,
    RealmRepresentation, UserRepresentation,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use eyre::{OptionExt, Report, WrapErr, ensure, eyre};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{DecodingKey, Validation, decode, decode_header};
use openstack_keystone_api_types::federation::{
    IdentityProviderCreateBuilder, IdentityProviderCreateRequest,
};
use openstack_keystone_api_types::v3::role::RoleRef;
use openstack_keystone_api_types::v4::mapping::{
    Authorization, DomainResolutionMode, IdentityBinding, IdentityMode, IdentitySource,
    MappingRule, MappingRuleSetCreate, MappingRuleSetCreateRequest, MatchCriteria,
};
use openstack_keystone_api_types::v4::oauth2_client::{GrantType, OAuth2ClientCreateResponse};
use openstack_keystone_core_types::oauth2_client::OPENSTACK_APIS_AUDIENCE;
use reqwest::{Client, StatusCode};
use serde::Deserialize;
use serde_json::Value;
use tracing::info;
use tracing_test::traced_test;
use uuid::Uuid;

const TOKEN_EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const JWT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";
const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

mod keystone_utils;
mod keycloak {
    #[allow(dead_code)]
    pub mod utils;
}

thread_local! {
    static CONFIG: &'static TestConfig = Box::leak(Box::new(TestConfig {
        client: keystone_utils::http_client(),
        keystone_url: env::var("KEYSTONE_URL").unwrap_or_default(),
    }));
}

struct TestConfig {
    client: Client,
    keystone_url: String,
}

fn get_config() -> &'static TestConfig {
    CONFIG.with(|config| *config)
}

#[derive(Deserialize)]
struct Discovery {
    issuer: String,
    token_endpoint: String,
    jwks_uri: String,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Deserialize)]
struct ExchangeTokenResponse {
    access_token: String,
    expires_in: u64,
    issued_token_type: String,
    token_type: String,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum Audience {
    Single(String),
    Multiple(Vec<String>),
}

#[derive(Deserialize)]
struct SubjectClaims {
    iss: String,
    aud: Audience,
    sub: String,
    preferred_username: String,
    jti: String,
    iat: u64,
    exp: u64,
}

struct SubjectToken {
    token: String,
    claims: SubjectClaims,
}

struct Fixture {
    admin_token: String,
    domain_id: String,
    discovery: Discovery,
    keycloak: KeycloakAdmin,
    realm: String,
    issuer: String,
    client_id: String,
    user: String,
    secret: String,
    password: String,
}

impl Fixture {
    async fn new() -> Result<Self, Report> {
        let config = get_config();
        ensure!(!config.keystone_url.is_empty(), "KEYSTONE_URL must be set");
        let keycloak_url = env::var("KEYCLOAK_URL").wrap_err("KEYCLOAK_URL must be set")?;
        env::var("KEYCLOAK_PASSWORD").wrap_err("KEYCLOAK_PASSWORD must be set")?;

        let keycloak = keycloak::utils::get_keycloak_admin(&config.client)
            .await
            .wrap_err("authenticate to Keycloak")?;
        let admin_token = authenticate_keystone(
            config,
            serde_json::json!({"project": {
                "name": "admin",
                "domain": {"id": "default"}
            }}),
        )
        .await?;
        let domain_id = create_op_domain(config, &admin_token).await?;
        let discovery = match wait_for_discovery(config, &domain_id).await {
            Ok(discovery) => discovery,
            Err(error) => {
                let _ = cleanup_op_domain(config, &admin_token, &domain_id).await;
                return Err(error);
            }
        };

        let realm = format!("exchange-{}", Uuid::new_v4().simple());
        let fixture = Self {
            admin_token,
            domain_id,
            discovery,
            keycloak,
            realm: realm.clone(),
            issuer: format!("{}/realms/{realm}", keycloak_url.trim_end_matches('/')),
            client_id: "exchange-fixture".into(),
            user: "exchange-user".into(),
            secret: Uuid::new_v4().to_string(),
            password: Uuid::new_v4().to_string(),
        };

        if let Err(error) = fixture.initialize().await {
            let _ = fixture.cleanup().await;
            return Err(error);
        }
        Ok(fixture)
    }

    async fn initialize(&self) -> Result<(), Report> {
        self.provision_realm(&self.realm).await
    }

    /// Create a realm with the fixture client and user. The client's audience
    /// is the Keystone token endpoint, as a trusted assertion requires.
    async fn provision_realm(&self, realm: &str) -> Result<(), Report> {
        self.keycloak
            .post(RealmRepresentation {
                realm: Some(realm.to_string()),
                enabled: Some(true),
                ssl_required: Some("none".into()),
                access_token_lifespan: Some(120),
                ..Default::default()
            })
            .await
            .wrap_err("create isolated Keycloak realm")?;
        let audience = &self.discovery.token_endpoint;
        let client = client_config(&self.client_id, &self.secret, audience);
        self.keycloak
            .realm_clients_post(realm, client)
            .await
            .wrap_err("configure Keycloak client and audience")?;
        self.keycloak
            .realm_users_post(
                realm,
                UserRepresentation {
                    username: Some(self.user.clone()),
                    enabled: Some(true),
                    first_name: Some("Exchange".into()),
                    last_name: Some("Fixture".into()),
                    email: Some("exchange-fixture@example.invalid".into()),
                    credentials: vec![CredentialRepresentation {
                        type_: Some("password".into()),
                        value: Some(self.password.clone()),
                        temporary: Some(false),
                        ..Default::default()
                    }]
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .wrap_err("create Keycloak test user")?;
        Ok(())
    }

    async fn issue_subjects(&self) -> Result<(SubjectToken, SubjectToken), Report> {
        let client = &get_config().client;
        let user_claims = issue_subject(
            client,
            &self.issuer,
            &[
                ("grant_type", "password"),
                ("client_id", &self.client_id),
                ("client_secret", &self.secret),
                ("username", &self.user),
                ("password", &self.password),
            ],
        )
        .await
        .wrap_err("issue a user JWT")?;
        let service_claims = issue_subject(
            client,
            &self.issuer,
            &[
                ("grant_type", "client_credentials"),
                ("client_id", &self.client_id),
                ("client_secret", &self.secret),
            ],
        )
        .await
        .wrap_err("issue a service account JWT")?;
        Ok((user_claims, service_claims))
    }

    async fn configure_exchange(&self) -> Result<(String, String), Report> {
        let config = keystone_utils::get_config();
        // Only the exchange setup needs system scope, to manage identity
        // providers, mapping rulesets, and OAuth2 clients.
        let system_admin_token =
            authenticate_keystone(get_config(), serde_json::json!({"system": {"all": true}}))
                .await?;
        let mapping_id = format!("exchange-{}", Uuid::new_v4().simple());
        keystone_utils::create_idp(
            config,
            &system_admin_token,
            IdentityProviderCreateRequest {
                identity_provider: IdentityProviderCreateBuilder::default()
                    .name(format!("Keycloak {}", Uuid::new_v4().simple()))
                    .enabled(true)
                    .domain_id(&self.domain_id)
                    .oidc_discovery_url(&self.issuer)
                    .bound_issuer(&self.issuer)
                    .build()?,
            },
        )
        .await
        .wrap_err("register Keycloak issuer with Keystone")?;

        let roles: Value = config
            .client
            .get(format!("{}/v3/roles", config.keystone_url))
            .query(&[("name", "reader")])
            .header("x-auth-token", &system_admin_token)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let available = roles["roles"].as_array().cloned().unwrap_or_default();
        let reader = available
            .iter()
            .find(|role| role["name"] == "reader" && role["domain_id"].is_null())
            .ok_or_else(|| {
                eyre!(
                    "Keystone has no global reader role; roles named reader: {}",
                    Value::Array(available.clone())
                )
            })?;
        let reader_role = RoleRef {
            domain_id: reader["domain_id"].as_str().map(str::to_owned),
            id: reader["id"]
                .as_str()
                .ok_or_eyre("Keystone reader role has no id")?
                .to_string(),
            name: "reader".into(),
            links: None,
        };
        keystone_utils::create_ruleset(
            config,
            &system_admin_token,
            MappingRuleSetCreateRequest {
                mapping: MappingRuleSetCreate {
                    mapping_id: Some(mapping_id),
                    domain_id: Some(self.domain_id.clone()),
                    source: IdentitySource::TokenExchange {
                        issuer: self.issuer.clone(),
                    },
                    domain_resolution_mode: DomainResolutionMode::Fixed,
                    enabled: true,
                    rules: vec![MappingRule {
                        name: "external-subject".into(),
                        description: None,
                        r#match: MatchCriteria::AllOf(Vec::new()),
                        identity: IdentityBinding {
                            identity_mode: Some(IdentityMode::Ephemeral),
                            user_name: "${claims.preferred_username}".into(),
                            user_id: None,
                            user_domain_id: None,
                            is_system: false,
                        },
                        authorizations: vec![Authorization::Domain {
                            domain_id: self.domain_id.clone(),
                            roles: vec![reader_role],
                        }],
                        groups: Vec::new(),
                    }],
                },
            },
        )
        .await
        .wrap_err("create issuer-bound ephemeral identity mapping")?;

        let response = config
            .client
            .post(format!(
                "{}/v4/oauth2/{}/clients",
                config.keystone_url, self.domain_id
            ))
            .header("x-auth-token", &system_admin_token)
            .json(&serde_json::json!({"oauth2_client": {
                "provider_id": format!("exchange-{}", Uuid::new_v4().simple()),
                "name": "Keycloak external JWT exchange demo",
                "confidential": true,
                "grant_types": [TOKEN_EXCHANGE_GRANT],
                "allowed_scopes": ["openstack:api"],
                "token_endpoint_auth_method": "client_secret_post",
                "require_pkce": false
            }}))
            .send()
            .await?;
        let status = response.status();
        if !status.is_success() {
            let body = response.text().await?;
            return Err(eyre!(
                "create OAuth2 exchange client failed with {status}: {body}"
            ));
        }
        let client: OAuth2ClientCreateResponse = response
            .json()
            .await
            .wrap_err("read OAuth2 exchange client response")?;
        ensure!(
            client
                .oauth2_client
                .grant_types
                .contains(&GrantType::TokenExchange),
            "created OAuth2 client is missing the token-exchange grant"
        );
        let secret = client
            .client_secret
            .ok_or_eyre("confidential OAuth2 exchange client has no secret")?;
        Ok((client.oauth2_client.client_id, secret))
    }

    async fn run_exchange_demo(&self) -> Result<(), Report> {
        info!(domain_id = %self.domain_id, "Preparing live Keycloak JWT exchange");
        let (client_id, client_secret) = self.configure_exchange().await?;
        info!("Registered trusted Keycloak issuer, mapping, and confidential client");

        let (user_subject, service_subject) = self.issue_subjects().await?;
        check_claims(
            &user_subject.claims,
            &self.issuer,
            &self.discovery.token_endpoint,
            &self.user,
        )?;
        check_claims(
            &service_subject.claims,
            &self.issuer,
            &self.discovery.token_endpoint,
            &format!("service-account-{}", self.client_id),
        )?;
        ensure!(
            user_subject.claims.sub != service_subject.claims.sub,
            "Keycloak user and service account unexpectedly share a subject"
        );

        let jwks: JwkSet = get_config()
            .client
            .get(&self.discovery.jwks_uri)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await
            .wrap_err("read Keystone signing JWKS")?;
        openstack_keystone_jwt_crypto::install()?;

        let user_sub = exchange_and_verify_subject(
            self,
            &client_id,
            &client_secret,
            &jwks,
            &user_subject,
            &self.user,
        )
        .await?;
        let service_username = format!("service-account-{}", self.client_id);
        let service_sub = exchange_and_verify_subject(
            self,
            &client_id,
            &client_secret,
            &jwks,
            &service_subject,
            &service_username,
        )
        .await?;
        ensure!(
            user_sub != service_sub,
            "Keystone issued the same subject for user and service-account assertions"
        );

        let replay = exchange_subject(self, &client_id, &client_secret, &user_subject).await?;
        expect_invalid_grant(replay, "replayed assertion").await?;
        info!("Verified replay rejection for the already-exchanged user assertion");

        self.check_rejections(&client_id, &client_secret).await
    }

    /// Assertions Keystone must refuse even though Keycloak signed them: one
    /// from a realm Keystone does not trust, and one minted for another
    /// audience in the trusted realm.
    async fn check_rejections(&self, client_id: &str, client_secret: &str) -> Result<(), Report> {
        let client = &get_config().client;

        let rogue_realm = format!("rogue-{}", Uuid::new_v4().simple());
        let rogue = async {
            self.provision_realm(&rogue_realm).await?;
            let issuer = self.issuer.replace(&self.realm, &rogue_realm);
            let subject = self
                .issue_user_subject(client, &issuer, &self.client_id)
                .await?;
            expect_invalid_grant(
                exchange_subject(self, client_id, client_secret, &subject).await?,
                "assertion from an untrusted issuer",
            )
            .await
        }
        .await;
        let rogue_cleanup = self
            .keycloak
            .realm_delete(&rogue_realm)
            .await
            .wrap_err("delete untrusted Keycloak realm");
        rogue?;
        rogue_cleanup?;
        info!("Verified rejection of an assertion from an untrusted issuer");

        let other_client = "wrong-audience-fixture";
        self.keycloak
            .realm_clients_post(
                &self.realm,
                client_config(other_client, &self.secret, "https://other.example/token"),
            )
            .await
            .wrap_err("configure Keycloak client with another audience")?;
        let subject = self
            .issue_user_subject(client, &self.issuer, other_client)
            .await?;
        expect_invalid_grant(
            exchange_subject(self, client_id, client_secret, &subject).await?,
            "assertion minted for another audience",
        )
        .await?;
        info!("Verified rejection of an assertion minted for another audience");
        Ok(())
    }

    async fn issue_user_subject(
        &self,
        client: &Client,
        issuer: &str,
        client_id: &str,
    ) -> Result<SubjectToken, Report> {
        issue_subject(
            client,
            issuer,
            &[
                ("grant_type", "password"),
                ("client_id", client_id),
                ("client_secret", &self.secret),
                ("username", &self.user),
                ("password", &self.password),
            ],
        )
        .await
        .wrap_err("issue a user JWT")
    }

    async fn cleanup(&self) -> Result<(), Report> {
        let realm_result = self
            .keycloak
            .realm_delete(&self.realm)
            .await
            .wrap_err("delete isolated Keycloak realm");
        let config = get_config();
        let domain_result = cleanup_op_domain(config, &self.admin_token, &self.domain_id).await;
        realm_result?;
        domain_result
    }
}

async fn authenticate_keystone(config: &TestConfig, scope: Value) -> Result<String, Report> {
    let response = config
        .client
        .post(format!("{}/v3/auth/tokens", config.keystone_url))
        .json(&serde_json::json!({
            "auth": {
                "identity": {
                    "methods": ["password"],
                    "password": {"user": {
                        "name": "admin",
                        "password": "password",
                        "domain": {"id": "default"}
                    }}
                },
                "scope": scope
            }
        }))
        .send()
        .await?
        .error_for_status()?;
    response
        .headers()
        .get("X-Subject-Token")
        .ok_or_eyre("Keystone auth response has no X-Subject-Token")?
        .to_str()
        .wrap_err("Keystone token is not valid header text")
        .map(str::to_owned)
}

async fn create_op_domain(config: &TestConfig, token: &str) -> Result<String, Report> {
    let response: serde_json::Value = config
        .client
        .post(format!("{}/v3/domains", config.keystone_url))
        .header("x-auth-token", token)
        .json(&serde_json::json!({
            "domain": {
                "name": format!("exchange-{}", Uuid::new_v4().simple()),
                "enabled": true
            }
        }))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    response["domain"]["id"]
        .as_str()
        .map(str::to_owned)
        .ok_or_else(|| eyre!("Keystone domain response has no domain id: {response}"))
}

async fn wait_for_discovery(config: &TestConfig, domain_id: &str) -> Result<Discovery, Report> {
    let url = format!(
        "{}/v4/oauth2/{domain_id}/.well-known/openid-configuration",
        config.keystone_url
    );
    for _ in 0..80 {
        let response = config.client.get(&url).send().await?;
        if response.status() == StatusCode::OK {
            return response.json().await.wrap_err("read Keystone discovery");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Err(eyre!("discovery timed out for domain {domain_id}"))
}

async fn cleanup_op_domain(config: &TestConfig, token: &str, id: &str) -> Result<(), Report> {
    let url = format!("{}/v3/domains/{id}", config.keystone_url);
    let disable = config
        .client
        .patch(&url)
        .header("x-auth-token", token)
        .json(&serde_json::json!({"domain": {"enabled": false}}))
        .send()
        .await;
    let delete = config
        .client
        .delete(&url)
        .header("x-auth-token", token)
        .send()
        .await;
    if let Ok(response) = disable {
        ensure!(
            response.status().is_success() || response.status() == StatusCode::NOT_FOUND,
            "disable domain failed with {}",
            response.status()
        );
    }
    let response = delete.wrap_err("send Keystone domain delete")?;
    ensure!(
        response.status().is_success() || response.status() == StatusCode::NOT_FOUND,
        "delete domain failed with {}",
        response.status()
    );
    Ok(())
}

fn client_config(id: &str, secret: &str, audience: &str) -> ClientRepresentation {
    ClientRepresentation {
        client_id: Some(id.into()),
        secret: Some(secret.into()),
        enabled: Some(true),
        public_client: Some(false),
        client_authenticator_type: Some("client-secret".into()),
        protocol: Some("openid-connect".into()),
        standard_flow_enabled: Some(false),
        direct_access_grants_enabled: Some(true),
        service_accounts_enabled: Some(true),
        // Keep the basic scope for sub and profile for preferred_username.
        // Omit roles so its audience resolver cannot add another audience.
        default_client_scopes: vec!["basic".into(), "profile".into()].into(),
        protocol_mappers: vec![ProtocolMapperRepresentation {
            name: Some("keystone-token-endpoint".into()),
            protocol: Some("openid-connect".into()),
            protocol_mapper: Some("oidc-audience-mapper".into()),
            config: Some(HashMap::from([
                ("included.custom.audience".into(), audience.into()),
                ("access.token.claim".into(), "true".into()),
            ])),
            ..Default::default()
        }]
        .into(),
        ..Default::default()
    }
}

async fn issue_subject(
    client: &Client,
    issuer: &str,
    form: &[(&str, &str)],
) -> Result<SubjectToken, Report> {
    let response: TokenResponse = client
        .post(format!("{issuer}/protocol/openid-connect/token"))
        .form(form)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await
        .wrap_err("read Keycloak token response")?;
    let token = response.access_token;
    let mut segments = token.split('.');
    let header = segments.next().filter(|part| !part.is_empty());
    let payload = segments
        .next()
        .filter(|part| !part.is_empty())
        .ok_or_eyre("Keycloak token has no JWT payload")?;
    ensure!(
        header.is_some()
            && segments.next().is_some_and(|part| !part.is_empty())
            && segments.next().is_none(),
        "Keycloak token is not a signed compact JWT"
    );
    // Read the claims of our fixture to check how Keycloak minted it. This
    // does not verify a JWT or substitute for the exchange under test.
    let claims = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload)?)
        .wrap_err("decode claims from the Keycloak fixture")?;
    Ok(SubjectToken { token, claims })
}

async fn exchange_subject(
    fixture: &Fixture,
    client_id: &str,
    client_secret: &str,
    subject: &SubjectToken,
) -> Result<reqwest::Response, Report> {
    Ok(get_config()
        .client
        .post(format!(
            "{}/v4/oauth2/{}/token",
            get_config().keystone_url,
            fixture.domain_id
        ))
        .form(&[
            ("grant_type", TOKEN_EXCHANGE_GRANT),
            ("subject_token_type", JWT_TOKEN_TYPE),
            ("subject_token", subject.token.as_str()),
            ("client_id", client_id),
            ("client_secret", client_secret),
            ("scope", "openstack:api"),
        ])
        .send()
        .await?)
}

async fn expect_invalid_grant(response: reqwest::Response, what: &str) -> Result<(), Report> {
    let status = response.status();
    let body: Value = response.json().await?;
    ensure!(
        status == StatusCode::BAD_REQUEST && body["error"] == "invalid_grant",
        "{what} was not rejected as invalid_grant (status {status}, body {body})"
    );
    Ok(())
}

async fn exchange_and_verify_subject(
    fixture: &Fixture,
    client_id: &str,
    client_secret: &str,
    jwks: &JwkSet,
    subject: &SubjectToken,
    expected_username: &str,
) -> Result<String, Report> {
    let response = exchange_subject(fixture, client_id, client_secret, subject).await?;
    let status = response.status();
    if !status.is_success() {
        let body = response.text().await?;
        return Err(eyre!(
            "Keystone token exchange failed with {status}: {body}"
        ));
    }
    let response: ExchangeTokenResponse = response
        .json()
        .await
        .wrap_err("read Keystone token-exchange response")?;
    ensure!(
        response.issued_token_type == ACCESS_TOKEN_TYPE,
        "Keystone returned an unexpected issued_token_type"
    );
    ensure!(
        response.token_type.eq_ignore_ascii_case("bearer"),
        "Keystone returned an unexpected token_type"
    );
    ensure!(
        response.expires_in > 0,
        "Keystone access token is already expired"
    );

    let claims =
        verify_keystone_access_token(&response.access_token, jwks, &fixture.discovery.issuer)?;
    ensure!(
        claims["client_id"].as_str() == Some(client_id),
        "Keystone access token has an unexpected client_id"
    );
    ensure!(
        claims["user_name"].as_str() == Some(expected_username),
        "Keystone access token has an unexpected mapped user_name"
    );
    ensure!(
        claims["scope_type"].as_str() == Some("domain")
            && claims["domain_id"].as_str() == Some(fixture.domain_id.as_str()),
        "Keystone access token has an unexpected authorization scope"
    );
    ensure!(
        claims["roles"]
            .as_array()
            .is_some_and(|roles| roles.iter().any(|role| role == "reader")),
        "Keystone access token is missing the mapped reader role"
    );
    let token_exp = claims["exp"]
        .as_u64()
        .ok_or_eyre("Keystone access token has no expiration")?;
    ensure!(
        token_exp <= subject.claims.exp,
        "Keystone access token outlives the external subject token"
    );
    let sub = claims["sub"]
        .as_str()
        .ok_or_eyre("Keystone access token has no subject")?
        .to_string();
    info!(
        scenario = expected_username,
        token_type = %response.token_type,
        expires_in = response.expires_in,
        scope = %fixture.domain_id,
        role = "reader",
        "Exchanged Keycloak assertion; verified Keystone JWT signature, scope, and mapped role"
    );
    Ok(sub)
}

fn verify_keystone_access_token(token: &str, jwks: &JwkSet, issuer: &str) -> Result<Value, Report> {
    let header = decode_header(token).wrap_err("decode Keystone access-token header")?;
    let kid = header
        .kid
        .ok_or_eyre("Keystone access-token header has no key id")?;
    let jwk = jwks
        .find(&kid)
        .ok_or_else(|| eyre!("Keystone signing key {kid} is not in the published JWKS"))?;
    let mut validation = Validation::new(header.alg);
    validation.set_issuer(&[issuer]);
    validation.set_audience(&[OPENSTACK_APIS_AUDIENCE]);
    validation.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
    Ok(decode::<Value>(token, &DecodingKey::from_jwk(jwk)?, &validation)?.claims)
}

fn check_claims(
    claims: &SubjectClaims,
    issuer: &str,
    audience: &str,
    user: &str,
) -> Result<(), Report> {
    ensure!(claims.iss == issuer, "unexpected Keycloak issuer");
    match &claims.aud {
        Audience::Single(aud) => ensure!(aud == audience, "unexpected Keycloak audience"),
        Audience::Multiple(aud) => ensure!(
            aud.len() == 1 && aud[0] == audience,
            "unexpected Keycloak audience list"
        ),
    }
    ensure!(
        claims.preferred_username == user,
        "unexpected Keycloak preferred_username"
    );
    ensure!(!claims.sub.is_empty(), "Keycloak subject is empty");
    ensure!(!claims.jti.is_empty(), "Keycloak token id is empty");
    ensure!(
        matches!(claims.exp.checked_sub(claims.iat), Some(1..=300)),
        "Keycloak assertion lifetime is outside the expected range"
    );
    Ok(())
}

#[tokio::test]
async fn keycloak_issues_user_and_service_account_subjects() -> Result<(), Report> {
    let fixture = Fixture::new().await?;
    let issued = fixture.issue_subjects().await;
    let cleanup = fixture.cleanup().await;
    let (user_subject, service_subject) = issued?;
    cleanup?;

    check_claims(
        &user_subject.claims,
        &fixture.issuer,
        &fixture.discovery.token_endpoint,
        &fixture.user,
    )?;
    check_claims(
        &service_subject.claims,
        &fixture.issuer,
        &fixture.discovery.token_endpoint,
        &format!("service-account-{}", fixture.client_id),
    )?;
    assert_ne!(user_subject.claims.sub, service_subject.claims.sub);
    assert_ne!(user_subject.claims.jti, service_subject.claims.jti);
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn keycloak_user_and_service_account_jwts_exchange_to_keystone_tokens() -> Result<(), Report>
{
    let fixture = Fixture::new().await?;
    let result = fixture.run_exchange_demo().await;
    let cleanup = fixture.cleanup().await;
    result?;
    cleanup?;
    Ok(())
}
