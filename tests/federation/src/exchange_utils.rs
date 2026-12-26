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

//! Helpers shared by the live external-JWT exchange suites.

#![allow(dead_code)]

use std::time::Duration;

use eyre::{OptionExt, Report, WrapErr, ensure, eyre};
use jsonwebtoken::jwk::JwkSet;
use jsonwebtoken::{DecodingKey, Validation, decode, decode_header};
use openstack_keystone_api_types::v3::role::RoleRef;
use openstack_keystone_api_types::v4::oauth2_client::{GrantType, OAuth2ClientCreateResponse};
use openstack_keystone_core_types::oauth2_client::OPENSTACK_APIS_AUDIENCE;
use reqwest::{Client, StatusCode};
use serde::Deserialize;
use serde_json::Value;
use uuid::Uuid;

pub const TOKEN_EXCHANGE_GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
pub const JWT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";
pub const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";

#[derive(Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
}

pub async fn authenticate_keystone(
    client: &Client,
    keystone_url: &str,
    scope: Value,
) -> Result<String, Report> {
    let response = client
        .post(format!("{}/v3/auth/tokens", keystone_url))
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

pub async fn create_op_domain(
    client: &Client,
    keystone_url: &str,
    token: &str,
) -> Result<String, Report> {
    let response: serde_json::Value = client
        .post(format!("{}/v3/domains", keystone_url))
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

pub async fn wait_for_discovery(
    client: &Client,
    keystone_url: &str,
    domain_id: &str,
) -> Result<Discovery, Report> {
    let url = format!("{keystone_url}/v4/oauth2/{domain_id}/.well-known/openid-configuration");
    for _ in 0..80 {
        let response = client.get(&url).send().await?;
        if response.status() == StatusCode::OK {
            return response.json().await.wrap_err("read Keystone discovery");
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
    Err(eyre!("discovery timed out for domain {domain_id}"))
}

pub async fn cleanup_op_domain(
    client: &Client,
    keystone_url: &str,
    token: &str,
    id: &str,
) -> Result<(), Report> {
    let url = format!("{}/v3/domains/{id}", keystone_url);
    let disable = client
        .patch(&url)
        .header("x-auth-token", token)
        .json(&serde_json::json!({"domain": {"enabled": false}}))
        .send()
        .await;
    let delete = client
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

pub fn verify_keystone_access_token(
    token: &str,
    jwks: &JwkSet,
    issuer: &str,
) -> Result<Value, Report> {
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

/// The global `reader` role.
pub async fn reader_role(
    client: &Client,
    keystone_url: &str,
    token: &str,
) -> Result<RoleRef, Report> {
    let roles: Value = client
        .get(format!("{keystone_url}/v3/roles"))
        .query(&[("name", "reader")])
        .header("x-auth-token", token)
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
    Ok(RoleRef {
        domain_id: None,
        id: reader["id"]
            .as_str()
            .ok_or_eyre("Keystone reader role has no id")?
            .to_string(),
        name: "reader".into(),
        links: None,
    })
}

/// Credentials of a confidential client created for a test.
pub struct ExchangeClient {
    pub client_id: String,
    pub secret: String,
    /// Identifies the client on the management API.
    pub provider_id: String,
}

/// Create a confidential client holding `grants`.
pub async fn create_exchange_client(
    client: &Client,
    keystone_url: &str,
    token: &str,
    domain_id: &str,
    grants: &[&str],
) -> Result<ExchangeClient, Report> {
    let response = client
        .post(format!("{keystone_url}/v4/oauth2/{domain_id}/clients"))
        .header("x-auth-token", token)
        .json(&serde_json::json!({"oauth2_client": {
            "provider_id": format!("exchange-{}", Uuid::new_v4().simple()),
            "name": "External JWT exchange test",
            "confidential": true,
            "grant_types": grants,
            "allowed_scopes": ["openstack:api"],
            "token_endpoint_auth_method": "client_secret_post",
            "require_pkce": false
        }}))
        .send()
        .await?;
    let status = response.status();
    if !status.is_success() {
        let body = response.text().await?;
        return Err(eyre!("create OAuth2 client failed with {status}: {body}"));
    }
    let created: OAuth2ClientCreateResponse = response
        .json()
        .await
        .wrap_err("read OAuth2 client response")?;
    if grants.contains(&TOKEN_EXCHANGE_GRANT) {
        ensure!(
            created
                .oauth2_client
                .grant_types
                .contains(&GrantType::TokenExchange),
            "created OAuth2 client is missing the token-exchange grant"
        );
    }
    let secret = created
        .client_secret
        .ok_or_eyre("confidential OAuth2 client has no secret")?;
    Ok(ExchangeClient {
        client_id: created.oauth2_client.client_id,
        secret,
        provider_id: created.oauth2_client.provider_id,
    })
}

/// The exchanged token authenticates to the Keystone API as a bearer (ADR
/// 0049 §9). The mapped role may not allow the call, so `403` passes too.
pub async fn ensure_keystone_api_accepts(
    client: &Client,
    keystone_url: &str,
    token: &str,
) -> Result<(), Report> {
    let status = client
        .get(format!("{keystone_url}/v3/auth/projects"))
        .bearer_auth(token)
        .send()
        .await?
        .status();
    ensure!(
        matches!(status, StatusCode::OK | StatusCode::FORBIDDEN),
        "the Keystone API did not accept the exchanged token: {status}"
    );
    Ok(())
}

/// RFC 7662 introspection of `token` by `(client_id, client_secret)`.
pub async fn introspect(
    client: &Client,
    keystone_url: &str,
    domain_id: &str,
    credentials: (&str, &str),
    token: &str,
) -> Result<Value, Report> {
    Ok(client
        .post(format!("{keystone_url}/v4/oauth2/{domain_id}/introspect"))
        .form(&[
            ("client_id", credentials.0),
            ("client_secret", credentials.1),
            ("token", token),
            ("token_type_hint", "access_token"),
        ])
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?)
}
