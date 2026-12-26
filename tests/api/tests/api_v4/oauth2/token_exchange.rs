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
//! Live-server RFC 8693 token exchange: the request rules of the grant for a
//! client authenticating with its secret. A successful external JWT exchange
//! needs an identity provider and is tested in `tests/federation`.

use eyre::Result;
use openstack_keystone_api_types::v3::domain::Domain;
use reqwest::StatusCode;
use serde_json::{Value, json};
use test_api::guard::{AsyncResourceGuard, ResourceGuard};
use tracing_test::traced_test;

use test_api::oauth2_browser::*;

const GRANT: &str = "urn:ietf:params:oauth:grant-type:token-exchange";
const JWT_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:jwt";
const ACCESS_TOKEN_TYPE: &str = "urn:ietf:params:oauth:token-type:access_token";
const SUBJECT_TOKEN: &str = "not-a-token";

struct Fixture {
    domain_id_guard: AsyncResourceGuard<Domain>,
    domain_id: String,
    client: BrowserClient,
}

async fn exchange_client(domain_id: &str, grants: Value) -> Result<BrowserClient> {
    create_browser_client(
        domain_id,
        json!({
            "confidential": true,
            "grant_types": grants,
            "allowed_scopes": ["openstack:api"],
            "token_endpoint_auth_method": "client_secret_basic",
            "require_pkce": false,
            "redirect_uris": [],
            "post_logout_redirect_uris": [],
        }),
    )
    .await
}

async fn fixture() -> Result<Fixture> {
    let domain_id_guard = create_ready_domain("xchg").await?;
    let domain_id = domain_id_guard.id.clone();
    let client = exchange_client(&domain_id, json!([GRANT])).await?;
    Ok(Fixture {
        domain_id_guard,
        domain_id,
        client,
    })
}

async fn exchange(
    domain_id: &str,
    client: &BrowserClient,
    secret: Option<&str>,
    form: &[(&str, &str)],
) -> Result<(StatusCode, Value)> {
    let secret = secret
        .or(client.client_secret.as_deref())
        .unwrap_or_default();
    let mut all = vec![("grant_type", GRANT)];
    all.extend_from_slice(form);
    let rsp = test_api::common::http_client()
        .post(base_url()?.join(&format!("v4/oauth2/{domain_id}/token"))?)
        .basic_auth(&client.client_id, Some(secret))
        .form(&all)
        .send()
        .await?;
    let status = rsp.status();
    Ok((status, rsp.json().await.unwrap_or(Value::Null)))
}

#[tokio::test]
#[traced_test]
async fn test_token_exchange_requires_subject_token_type() -> Result<()> {
    let f = fixture().await?;
    let (status, body) = exchange(
        &f.domain_id,
        &f.client,
        None,
        &[("subject_token", SUBJECT_TOKEN)],
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_request");
    assert_eq!(
        body["error_description"],
        "missing required parameter: subject_token_type"
    );
    f.domain_id_guard.delete().await?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_token_exchange_rejects_unsupported_subject_token_type() -> Result<()> {
    let f = fixture().await?;
    let (status, body) = exchange(
        &f.domain_id,
        &f.client,
        None,
        &[
            ("subject_token", SUBJECT_TOKEN),
            ("subject_token_type", "urn:example:token-type:unsupported"),
        ],
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_request");
    assert_eq!(
        body["error_description"],
        "subject_token_type `urn:example:token-type:unsupported` is not supported"
    );
    f.domain_id_guard.delete().await?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_token_exchange_requires_subject_token() -> Result<()> {
    let f = fixture().await?;
    let (status, body) = exchange(&f.domain_id, &f.client, None, &[]).await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_request");
    f.domain_id_guard.delete().await?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_token_exchange_rejects_garbage_subject_token() -> Result<()> {
    let f = fixture().await?;
    let (status, body) = exchange(
        &f.domain_id,
        &f.client,
        None,
        &[
            ("subject_token", SUBJECT_TOKEN),
            ("subject_token_type", JWT_TOKEN_TYPE),
        ],
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "invalid_grant");
    f.domain_id_guard.delete().await?;
    Ok(())
}

/// A client cannot exchange a Keystone token for itself, not even a delegated
/// one.
#[tokio::test]
#[traced_test]
async fn test_token_exchange_rejects_keystone_subject_token() -> Result<()> {
    let f = fixture().await?;
    let (user_id, username, project_id) = project_role_user(&f.domain_id, "member").await?;
    let scoped = project_token(&f.domain_id, &username, &project_id).await?;
    let delegated = app_cred_token(&user_id, &scoped).await?;
    for subject_type in [
        ACCESS_TOKEN_TYPE,
        "urn:openstack:params:oauth:token-type:keystone",
        JWT_TOKEN_TYPE,
    ] {
        let (status, body) = exchange(
            &f.domain_id,
            &f.client,
            None,
            &[
                ("subject_token", &delegated),
                ("subject_token_type", subject_type),
            ],
        )
        .await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{subject_type}: {body}");
        assert!(body.get("access_token").is_none(), "{body}");
    }
    f.domain_id_guard.delete().await?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_token_exchange_wrong_secret_is_invalid_client() -> Result<()> {
    let f = fixture().await?;
    let (status, body) = exchange(
        &f.domain_id,
        &f.client,
        Some("wrong-secret"),
        &[
            ("subject_token", SUBJECT_TOKEN),
            ("subject_token_type", JWT_TOKEN_TYPE),
        ],
    )
    .await?;
    assert_eq!(status, StatusCode::UNAUTHORIZED, "{body}");
    assert_eq!(body["error"], "invalid_client");
    f.domain_id_guard.delete().await?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_token_exchange_requires_grant_on_client() -> Result<()> {
    let f = fixture().await?;
    let client = exchange_client(&f.domain_id, json!(["client_credentials"])).await?;
    let (status, body) = exchange(
        &f.domain_id,
        &client,
        None,
        &[
            ("subject_token", SUBJECT_TOKEN),
            ("subject_token_type", JWT_TOKEN_TYPE),
        ],
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{body}");
    assert_eq!(body["error"], "unauthorized_client");
    f.domain_id_guard.delete().await?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_token_exchange_rejects_unsupported_rfc8693_parameters() -> Result<()> {
    let f = fixture().await?;
    for (name, value, code) in [
        ("requested_token_type", "", "invalid_request"),
        (
            "requested_token_type",
            "urn:ietf:params:oauth:token-type:jwt",
            "invalid_request",
        ),
        ("actor_token", "", "invalid_request"),
        ("actor_token", "actor", "invalid_request"),
        (
            "actor_token_type",
            "urn:ietf:params:oauth:token-type:jwt",
            "invalid_request",
        ),
        ("resource", "https://service.example", "invalid_target"),
        ("scope", "openid", "invalid_scope"),
        ("subject_token_type", "", "invalid_request"),
    ] {
        let mut form = vec![("subject_token", SUBJECT_TOKEN)];
        if name != "subject_token_type" {
            form.push(("subject_token_type", JWT_TOKEN_TYPE));
        }
        form.push((name, value));
        let (status, body) = exchange(&f.domain_id, &f.client, None, &form).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{name}: {body}");
        assert_eq!(body["error"], code, "{name}: {body}");
        assert!(body.get("access_token").is_none(), "{body}");
    }
    f.domain_id_guard.delete().await?;
    Ok(())
}

#[tokio::test]
#[traced_test]
async fn test_token_exchange_grant_is_admin_only_for_clients() -> Result<()> {
    // Enabling the grant on a client is a system-admin operation.
    let domain_id_guard = create_ready_domain("xchg-gate").await?;
    let domain_id = domain_id_guard.id.clone();
    let manager = project_role_token(&domain_id, "manager").await?;
    let rsp = test_api::common::http_client()
        .post(base_url()?.join(&format!("v4/oauth2/{domain_id}/clients"))?)
        .header("x-auth-token", manager)
        .json(&json!({"oauth2_client": {
            "provider_id": "gate-client",
            "name": "gate",
            "confidential": true,
            "grant_types": [GRANT],
            "allowed_scopes": ["openid"],
            "token_endpoint_auth_method": "client_secret_basic",
            "require_pkce": false,
        }}))
        .send()
        .await?;
    assert!(
        rsp.status() == StatusCode::FORBIDDEN || rsp.status() == StatusCode::UNAUTHORIZED,
        "{}",
        rsp.status()
    );
    domain_id_guard.delete().await?;
    Ok(())
}
