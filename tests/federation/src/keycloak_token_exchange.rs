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

//! Checks the real Keycloak inputs for the token exchange suite (#1366).

use std::{collections::HashMap, env, time::Duration};

use ::keycloak::types::{
    ClientRepresentation, CredentialRepresentation, ProtocolMapperRepresentation,
    RealmRepresentation, UserRepresentation,
};
use ::keycloak::KeycloakAdmin;
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use eyre::{OptionExt, Report, WrapErr, ensure, eyre};
use reqwest::{Client, StatusCode};
use serde::Deserialize;
use uuid::Uuid;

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
    token_endpoint: String,
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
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
        let admin_token = authenticate_keystone(config).await?;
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
        self.keycloak
            .post(RealmRepresentation {
                realm: Some(self.realm.clone()),
                enabled: Some(true),
                ssl_required: Some("none".into()),
                access_token_lifespan: Some(120),
                ..Default::default()
            })
            .await
            .wrap_err("create isolated Keycloak realm")?;
        self.keycloak
            .realm_clients_post(
                &self.realm,
                client_config(
                    &self.client_id,
                    &self.secret,
                    &self.discovery.token_endpoint,
                ),
            )
            .await
            .wrap_err("configure Keycloak client and audience")?;
        self.keycloak
            .realm_users_post(
                &self.realm,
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

    async fn issue_subjects(&self) -> Result<(SubjectClaims, SubjectClaims), Report> {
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

    async fn cleanup(&self) -> Result<(), Report> {
        let realm_result = self
            .keycloak
            .realm_delete(&self.realm)
            .await
            .wrap_err("delete isolated Keycloak realm");
        let domain_result = cleanup_op_domain(
            get_config(),
            &self.admin_token,
            &self.domain_id,
        )
        .await;
        realm_result?;
        domain_result
    }
}

async fn authenticate_keystone(config: &TestConfig) -> Result<String, Report> {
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
                "scope": {"project": {
                    "name": "admin",
                    "domain": {"id": "default"}
                }}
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
    Err(eyre!("OAuth2 discovery for domain {domain_id} was not ready"))
}

async fn cleanup_op_domain(
    config: &TestConfig,
    token: &str,
    domain_id: &str,
) -> Result<(), Report> {
    let url = format!("{}/v3/domains/{domain_id}", config.keystone_url);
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
        // Exclude the "roles" scope and its audience resolver. The subject
        // profile requires the Keystone token endpoint as the sole audience.
        default_client_scopes: vec!["profile".into()].into(),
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
) -> Result<SubjectClaims, Report> {
    let response: TokenResponse = client
        .post(format!("{issuer}/protocol/openid-connect/token"))
        .form(form)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await
        .wrap_err("read Keycloak token response")?;
    let mut segments = response.access_token.split('.');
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
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(payload)?)
        .wrap_err("decode claims from the Keycloak fixture")
}

fn check_claims(claims: &SubjectClaims, issuer: &str, audience: &str, user: &str) {
    assert_eq!(claims.iss, issuer);
    match &claims.aud {
        Audience::Single(aud) => assert_eq!(aud, audience),
        Audience::Multiple(aud) => assert_eq!(aud, &[audience]),
    }
    assert_eq!(claims.preferred_username, user);
    assert!(!claims.sub.is_empty());
    assert!(!claims.jti.is_empty());
    assert!(matches!(claims.exp.checked_sub(claims.iat), Some(1..=300)));
}

#[tokio::test]
async fn keycloak_issues_user_and_service_account_subjects() -> Result<(), Report> {
    let fixture = Fixture::new().await?;
    let issued = fixture.issue_subjects().await;
    let cleanup = fixture.cleanup().await;
    let (user_claims, service_claims) = issued?;
    cleanup?;

    check_claims(
        &user_claims,
        &fixture.issuer,
        &fixture.discovery.token_endpoint,
        &fixture.user,
    );
    check_claims(
        &service_claims,
        &fixture.issuer,
        &fixture.discovery.token_endpoint,
        &format!("service-account-{}", fixture.client_id),
    );
    assert_ne!(user_claims.sub, service_claims.sub);
    assert_ne!(user_claims.jti, service_claims.jti);
    Ok(())
}
