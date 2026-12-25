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
//!
//! Not covered: disabling the Keycloak user. Keystone verifies assertions
//! offline, so one issued before the user was disabled stays usable until it
//! expires.

use std::{collections::HashMap, env, time::Duration};

use ::keycloak::KeycloakAdmin;
use ::keycloak::types::{
    ClientRepresentation, ComponentRepresentation, CredentialRepresentation,
    ProtocolMapperRepresentation, RealmRepresentation, UserRepresentation,
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use eyre::{OptionExt, Report, WrapErr, ensure, eyre};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{Algorithm, EncodingKey, Header, decode_header, encode};
use openstack_keystone_api_types::federation::{
    IdentityProviderCreateBuilder, IdentityProviderCreateRequest,
};
use openstack_keystone_api_types::v4::mapping::{
    Authorization, ClaimCondition, DomainResolutionMode, IdentityBinding, IdentityMode,
    IdentitySource, MappingRule, MappingRuleSetCreate, MappingRuleSetCreateRequest, MatchCondition,
    MatchCriteria,
};
use reqwest::{Client, StatusCode};
use serde::Deserialize;
use serde_json::Value;
use tracing::info;
use tracing_test::traced_test;
use uuid::Uuid;

const JWT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";
const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

mod exchange_utils;
mod keystone_utils;
use exchange_utils::*;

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
            &config.client,
            &config.keystone_url,
            serde_json::json!({"project": {
                "name": "admin",
                "domain": {"id": "default"}
            }}),
        )
        .await?;
        let domain_id =
            create_op_domain(&config.client, &config.keystone_url, &admin_token).await?;
        let discovery =
            match wait_for_discovery(&config.client, &config.keystone_url, &domain_id).await {
                Ok(discovery) => discovery,
                Err(error) => {
                    let _ = cleanup_op_domain(
                        &config.client,
                        &config.keystone_url,
                        &admin_token,
                        &domain_id,
                    )
                    .await;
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
        self.create_user(realm, &self.user).await
    }

    /// Create an enabled user holding the fixture password.
    async fn create_user(&self, realm: &str, username: &str) -> Result<(), Report> {
        self.keycloak
            .realm_users_post(
                realm,
                UserRepresentation {
                    username: Some(username.into()),
                    enabled: Some(true),
                    first_name: Some("Exchange".into()),
                    last_name: Some("Fixture".into()),
                    email: Some(format!("{username}@example.invalid")),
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

    async fn system_token(&self) -> Result<String, Report> {
        let config = get_config();
        authenticate_keystone(
            &config.client,
            &config.keystone_url,
            serde_json::json!({"system": {"all": true}}),
        )
        .await
    }

    /// Trust the realm and map its fixture user and service account.
    async fn configure_exchange(&self) -> Result<ExchangeClient, Report> {
        let config = keystone_utils::get_config();
        // Only the exchange setup needs system scope, to manage identity
        // providers, mapping rulesets, and OAuth2 clients.
        let system_admin_token = self.system_token().await?;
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

        let reader = reader_role(&config.client, &config.keystone_url, &system_admin_token).await?;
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
                        r#match: MatchCriteria::AnyOf(
                            [
                                self.user.clone(),
                                format!("service-account-{}", self.client_id),
                            ]
                            .into_iter()
                            .map(|username| {
                                MatchCondition::Condition(ClaimCondition::Equals {
                                    claim: "preferred_username".into(),
                                    value: username.into(),
                                })
                            })
                            .collect(),
                        ),
                        identity: IdentityBinding {
                            identity_mode: Some(IdentityMode::Ephemeral),
                            user_name: "${claims.preferred_username}".into(),
                            user_id: None,
                            user_domain_id: None,
                            is_system: false,
                        },
                        authorizations: vec![Authorization::Domain {
                            domain_id: self.domain_id.clone(),
                            roles: vec![reader],
                        }],
                        groups: Vec::new(),
                    }],
                },
            },
        )
        .await
        .wrap_err("create issuer-bound ephemeral identity mapping")?;

        create_exchange_client(
            &config.client,
            &config.keystone_url,
            &system_admin_token,
            &self.domain_id,
            &[TOKEN_EXCHANGE_GRANT],
        )
        .await
    }

    async fn run_exchange_demo(&self) -> Result<(), Report> {
        info!(domain_id = %self.domain_id, "Preparing live Keycloak JWT exchange");
        let ExchangeClient {
            client_id,
            secret: client_secret,
            ..
        } = self.configure_exchange().await?;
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

    /// Forgeries, expired and unmapped assertions, and clients that may not
    /// exchange; then a signing key rotation in Keycloak.
    async fn run_negative_cases(&self) -> Result<(), Report> {
        let client = &get_config().client;
        let exchange = self.configure_exchange().await?;
        openstack_keystone_jwt_crypto::install()?;
        let subject = self
            .issue_user_subject(client, &self.issuer, &self.client_id)
            .await?;

        let forgeries = [
            ("tampered signature", tampered_signature(&subject)?),
            ("alg=none", unsigned(&subject)?),
            (
                "HS256 signed with the public key",
                self.hs256(&subject).await?,
            ),
        ];
        for (what, forged) in forgeries {
            expect_invalid_grant(self.exchange(&exchange, &forged).await?, what).await?;
        }
        self.check_expired(&exchange).await?;
        self.check_unmapped(&exchange).await?;
        self.check_clients(&subject).await?;

        // The genuine assertion still works, so the refusals above were not
        // caused by a broken setup. This also leaves the realm keys cached.
        expect_success(
            self.exchange(&exchange, &subject).await?,
            "the genuine assertion",
        )
        .await?;
        self.check_key_rotation(&exchange, &subject).await
    }

    async fn exchange(
        &self,
        exchange: &ExchangeClient,
        subject: &SubjectToken,
    ) -> Result<reqwest::Response, Report> {
        exchange_subject(self, &exchange.client_id, &exchange.secret, subject).await
    }

    /// The claims of `subject` signed with HS256, using the realm public key
    /// as the MAC secret (algorithm confusion).
    async fn hs256(&self, subject: &SubjectToken) -> Result<SubjectToken, Report> {
        let realm: Value = get_config()
            .client
            .get(&self.issuer)
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        let public_key = realm["public_key"]
            .as_str()
            .ok_or_eyre("Keycloak realm has no public key")?;
        let pem = format!("-----BEGIN PUBLIC KEY-----\n{public_key}\n-----END PUBLIC KEY-----\n");
        let mut header = Header::new(Algorithm::HS256);
        header.kid = decode_header(&subject.token)?.kid;
        let claims: Value = decode_payload(&subject.token)?;
        let token = encode(&header, &claims, &EncodingKey::from_secret(pem.as_bytes())?)?;
        subject_from(token)
    }

    async fn check_expired(&self, exchange: &ExchangeClient) -> Result<(), Report> {
        let short_lived = "short-lived-fixture";
        let mut config = client_config(short_lived, &self.secret, &self.discovery.token_endpoint);
        config.attributes = Some(HashMap::from([(
            "access.token.lifespan".into(),
            "1".into(),
        )]));
        self.keycloak
            .realm_clients_post(&self.realm, config)
            .await
            .wrap_err("configure a short-lived Keycloak client")?;
        let subject = self
            .issue_user_subject(&get_config().client, &self.issuer, short_lived)
            .await?;
        tokio::time::sleep(Duration::from_secs(3)).await;
        expect_invalid_grant(
            self.exchange(exchange, &subject).await?,
            "expired assertion",
        )
        .await
    }

    async fn check_unmapped(&self, exchange: &ExchangeClient) -> Result<(), Report> {
        let username = "unmapped-user";
        self.create_user(&self.realm, username).await?;
        let subject = issue_subject(
            &get_config().client,
            &self.issuer,
            &[
                ("grant_type", "password"),
                ("client_id", &self.client_id),
                ("client_secret", &self.secret),
                ("username", username),
                ("password", &self.password),
            ],
        )
        .await?;
        expect_invalid_grant(
            self.exchange(exchange, &subject).await?,
            "assertion no mapping rule matches",
        )
        .await
    }

    /// A client without the grant and a disabled client are refused.
    async fn check_clients(&self, subject: &SubjectToken) -> Result<(), Report> {
        let config = get_config();
        let system = self.system_token().await?;
        let without_grant = create_exchange_client(
            &config.client,
            &config.keystone_url,
            &system,
            &self.domain_id,
            &["client_credentials"],
        )
        .await?;
        expect_error(
            self.exchange(&without_grant, subject).await?,
            "unauthorized_client",
            "client without the grant",
        )
        .await?;

        let disabled = create_exchange_client(
            &config.client,
            &config.keystone_url,
            &system,
            &self.domain_id,
            &[TOKEN_EXCHANGE_GRANT],
        )
        .await?;
        config
            .client
            .put(format!(
                "{}/v4/oauth2/{}/clients/{}",
                config.keystone_url, self.domain_id, disabled.provider_id
            ))
            .header("x-auth-token", &system)
            .json(&serde_json::json!({"oauth2_client": {"enabled": false}}))
            .send()
            .await?
            .error_for_status()
            .wrap_err("disable the OAuth2 client")?;
        expect_error(
            self.exchange(&disabled, subject).await?,
            "invalid_client",
            "disabled client",
        )
        .await?;
        Ok(())
    }

    /// Give the realm a new signing key and check that Keystone fetches it.
    async fn check_key_rotation(
        &self,
        exchange: &ExchangeClient,
        before: &SubjectToken,
    ) -> Result<(), Report> {
        let component: ComponentRepresentation = serde_json::from_value(serde_json::json!({
            "name": "rotated-rsa",
            "providerId": "rsa-generated",
            "providerType": "org.keycloak.keys.KeyProvider",
            "config": {
                "priority": ["200"],
                "enabled": ["true"],
                "active": ["true"],
                "algorithm": ["RS256"]
            }
        }))?;
        self.keycloak
            .realm_components_post(&self.realm, component)
            .await
            .wrap_err("add a Keycloak signing key")?;
        let subject = self
            .issue_user_subject(&get_config().client, &self.issuer, &self.client_id)
            .await?;
        ensure!(
            decode_header(&subject.token)?.kid != decode_header(&before.token)?.kid,
            "Keycloak did not sign with the new key"
        );

        // Keystone fetches an issuer's keys at most once per 30 seconds, and a
        // refused assertion is not consumed, so retry the same one.
        let mut refused = String::new();
        for _ in 0..12 {
            let response = self.exchange(exchange, &subject).await?;
            if response.status().is_success() {
                return Ok(());
            }
            refused = response.text().await?;
            tokio::time::sleep(Duration::from_secs(5)).await;
        }
        Err(eyre!("the rotated key was never accepted: {refused}"))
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
        let domain_result = cleanup_op_domain(
            &config.client,
            &config.keystone_url,
            &self.admin_token,
            &self.domain_id,
        )
        .await;
        realm_result?;
        domain_result
    }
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
    subject_from(response.access_token)
}

fn decode_payload<T: serde::de::DeserializeOwned>(token: &str) -> Result<T, Report> {
    let payload = token.split('.').nth(1).ok_or_eyre("JWT has no payload")?;
    Ok(serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload)?)?)
}

/// `subject` with one character in the middle of its signature changed.
fn tampered_signature(subject: &SubjectToken) -> Result<SubjectToken, Report> {
    let (signed, signature) = subject
        .token
        .rsplit_once('.')
        .ok_or_eyre("JWT has no signature")?;
    let middle = signature.len() / 2;
    let tampered: String = signature
        .chars()
        .enumerate()
        .map(|(i, c)| match c {
            'A' if i == middle => 'B',
            _ if i == middle => 'A',
            _ => c,
        })
        .collect();
    subject_from(format!("{signed}.{tampered}"))
}

/// The claims of `subject` with `alg: none` and no signature.
fn unsigned(subject: &SubjectToken) -> Result<SubjectToken, Report> {
    let payload = subject
        .token
        .split('.')
        .nth(1)
        .ok_or_eyre("JWT has no payload")?;
    let header = URL_SAFE_NO_PAD.encode(br#"{"alg":"none","typ":"JWT"}"#);
    Ok(SubjectToken {
        token: format!("{header}.{payload}."),
        claims: decode_payload(&subject.token)?,
    })
}

fn subject_from(token: String) -> Result<SubjectToken, Report> {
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

async fn expect_error(response: reqwest::Response, code: &str, what: &str) -> Result<(), Report> {
    let status = response.status();
    let body: Value = response.json().await?;
    ensure!(
        status.is_client_error() && body["error"] == code,
        "{what} was not rejected as {code} (status {status}, body {body})"
    );
    Ok(())
}

async fn expect_success(response: reqwest::Response, what: &str) -> Result<(), Report> {
    let status = response.status();
    ensure!(
        status.is_success(),
        "{what} was refused with {status}: {}",
        response.text().await?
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
    let introspection = introspect(
        &get_config().client,
        &get_config().keystone_url,
        &fixture.domain_id,
        (client_id, client_secret),
        &response.access_token,
    )
    .await?;
    ensure!(
        introspection["active"] == true,
        "introspection does not report the exchanged token active: {introspection}"
    );
    ensure_keystone_api_accepts(
        &get_config().client,
        &get_config().keystone_url,
        &response.access_token,
    )
    .await?;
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
    ensure!(
        claims["amr"] == serde_json::json!(["external_jwt"]),
        "Keystone access token has an unexpected amr"
    );
    ensure!(
        claims["delegation_context"]["auth_method"] == "plain",
        "Keystone access token has an unexpected delegation_context"
    );
    // A 128-bit hash, so it may only fit a float.
    ensure!(
        claims["keystone_ruleset_version"]
            .as_f64()
            .is_some_and(|v| v > 0.0),
        "Keystone access token has no ruleset version"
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

#[tokio::test]
#[traced_test]
async fn keycloak_exchange_refusals_and_key_rotation() -> Result<(), Report> {
    let fixture = Fixture::new().await?;
    let result = fixture.run_negative_cases().await;
    let cleanup = fixture.cleanup().await;
    result?;
    cleanup?;
    Ok(())
}
