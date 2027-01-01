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
//! `OpenStack-Target` with a user's own `openstack:api` token (ADR 0049 §9).
//!
//! The token is unscoped and holds no roles. A request names its target and
//! the roles on it are resolved live.

use eyre::{Result, eyre};
use reqwest::StatusCode;
use serde_json::{Value, json};
use tracing_test::traced_test;
use uuid::Uuid;

use openstack_keystone_api_types::v4::oauth2_client::GrantType;

use test_api::common::{TestClient, http_client};
use test_api::guard::ResourceGuard;
use test_api::oauth2::*;
use test_api::oauth2_browser::{PASSWORD, base_url, create_browser_user, create_ready_domain};

/// Send `method path` as system admin; fail unless it succeeds.
async fn admin_call(method: reqwest::Method, path: &str, body: Option<Value>) -> Result<Value> {
    let mut admin = TestClient::new()?;
    admin.auth_admin_system().await?;
    let mut req = admin.client.request(method, admin.base_url.join(path)?);
    if let Some(body) = body {
        req = req.json(&body);
    }
    let rsp = req.send().await?;
    let status = rsp.status();
    let body: Value = rsp.json().await.unwrap_or(Value::Null);
    if !status.is_success() {
        return Err(eyre!("{path} failed with {status}: {body}"));
    }
    Ok(body)
}

async fn create_project(domain_id: &str) -> Result<String> {
    let body = admin_call(
        reqwest::Method::POST,
        "v3/projects",
        Some(json!({"project": {
            "name": format!("target-project-{}", Uuid::new_v4().simple()),
            "domain_id": domain_id,
        }})),
    )
    .await?;
    Ok(body["project"]["id"]
        .as_str()
        .ok_or_else(|| eyre!("no project id in {body}"))?
        .to_string())
}

/// The user's own `openstack:api` token, from the device grant.
async fn user_api_token(
    domain_id: &str,
    client_id: &str,
    username: &str,
    scope: &str,
) -> Result<String> {
    let start = start_device_authorization(domain_id, client_id, Some(scope)).await?;
    let session = DeviceBrowserSession::new(domain_id)?;
    let (_, _) = session.get_entry().await?;
    let (status, login_html) = session.submit_user_code(&start.user_code).await?;
    assert_eq!(status, StatusCode::OK);
    let login_csrf = extract_hidden_value(&login_html, "csrf_token")
        .ok_or_else(|| eyre!("login form without csrf_token"))?;
    let (status, consent_html) = session
        .submit_login(&login_csrf, username, PASSWORD)
        .await?;
    assert_eq!(status, StatusCode::OK);
    let consent_csrf = extract_hidden_value(&consent_html, "csrf_token")
        .ok_or_else(|| eyre!("consent form without csrf_token"))?;
    let (status, _) = session.submit_consent(&consent_csrf, "allow").await?;
    assert_eq!(status, StatusCode::OK);
    let (status, body) = poll_device_token(domain_id, client_id, &start.device_code).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    body["access_token"]
        .as_str()
        .map(str::to_string)
        .ok_or_else(|| eyre!("no access_token in {body}"))
}

/// `GET path` with the bearer token and, when given, an `OpenStack-Target`.
async fn get_as(token: &str, path: &str, target: Option<&str>) -> Result<(StatusCode, Value)> {
    let mut req = http_client()
        .get(base_url()?.join(path)?)
        .bearer_auth(token);
    if let Some(target) = target {
        req = req.header("OpenStack-Target", target);
    }
    let rsp = req.send().await?;
    let status = rsp.status();
    Ok((status, rsp.json().await.unwrap_or(Value::Null)))
}

fn project_ids(body: &Value) -> Vec<&str> {
    body["projects"]
        .as_array()
        .map(|p| p.iter().filter_map(|p| p["id"].as_str()).collect())
        .unwrap_or_default()
}

#[tokio::test]
#[traced_test]
async fn test_openstack_target_binds_user_api_token() -> Result<()> {
    let domain_guard = create_ready_domain("target").await?;
    let domain_id = domain_guard.id.clone();
    let (user_id, username) = create_browser_user(&domain_id).await?;
    let project_id = create_project(&domain_id).await?;
    // The user holds nothing on this one.
    let other_project_id = create_project(&domain_id).await?;

    // `reader` on the domain.
    let roles = admin_call(reqwest::Method::GET, "v3/roles?name=reader", None).await?;
    let reader_id = roles["roles"][0]["id"]
        .as_str()
        .ok_or_else(|| eyre!("`reader` role not found: {roles}"))?;
    admin_call(
        reqwest::Method::PUT,
        &format!("v3/domains/{domain_id}/users/{user_id}/roles/{reader_id}"),
        None,
    )
    .await?;

    let provider_id = format!("target-header-{}", Uuid::new_v4().simple());
    let (client_id, _) = register_client(
        &domain_id,
        &provider_id,
        vec![GrantType::DeviceCode],
        vec![
            "openid".to_string(),
            "openstack:api".to_string(),
            "openstack:account".to_string(),
        ],
        false,
    )
    .await?;
    let token = user_api_token(&domain_id, &client_id, &username, "openstack:api").await?;

    let domain_target = format!(r#"domain="{domain_id}""#);
    let list_path = format!("v3/projects?domain_id={domain_id}");

    // Bound to the domain, the user's `reader` role lists and shows.
    let (status, body) = get_as(&token, &list_path, Some(&domain_target)).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(project_ids(&body).contains(&project_id.as_str()), "{body}");
    let (status, body) = get_as(
        &token,
        &format!("v3/projects/{project_id}"),
        Some(&domain_target),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");

    // No target: the unscoped token has no roles to decide on.
    let (status, _) = get_as(&token, &list_path, None).await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    // Targets the user holds no roles on, and one that does not exist, are
    // refused alike.
    for target in [
        format!(r#"project="{other_project_id}""#),
        r#"system-scope="all""#.to_string(),
        r#"domain="no-such-domain""#.to_string(),
    ] {
        let (status, _) = get_as(&token, &list_path, Some(&target)).await?;
        assert_eq!(status, StatusCode::FORBIDDEN, "{target}");
    }

    // A malformed or unsupported header is a 400.
    for target in [
        format!("domain={domain_id}"),
        format!(r#"domain-name="{domain_id}""#),
    ] {
        let (status, _) = get_as(&token, &list_path, Some(&target)).await?;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{target}");
    }

    // With a system role the same token takes the system target.
    admin_call(
        reqwest::Method::PUT,
        &format!("v3/system/users/{user_id}/roles/{reader_id}"),
        None,
    )
    .await?;
    let (status, body) = get_as(&token, &list_path, Some(r#"system-scope="all""#)).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert!(project_ids(&body).contains(&project_id.as_str()), "{body}");

    // Bound, the application reaches what the user reaches.
    let (status, body) = get_as(
        &token,
        &format!("v3/users?domain_id={domain_id}"),
        Some(&domain_target),
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");

    // Reading the user's own secrets needs `openstack:account` on top.
    let secrets = format!("v3/credentials?user_id={user_id}");
    let (status, body) = get_as(&token, &secrets, None).await?;
    assert_eq!(status, StatusCode::FORBIDDEN, "{body}");
    let account_token = user_api_token(
        &domain_id,
        &client_id,
        &username,
        "openstack:api openstack:account",
    )
    .await?;
    let (status, body) = get_as(&account_token, &secrets, None).await?;
    assert_eq!(status, StatusCode::OK, "{body}");

    domain_guard.delete().await?;
    Ok(())
}

/// `method path` with the bearer token, an optional `OpenStack-Target` and an
/// optional JSON body.
async fn call_as(
    token: &str,
    method: reqwest::Method,
    path: &str,
    target: Option<&str>,
    body: Option<Value>,
) -> Result<(StatusCode, Value)> {
    let mut req = http_client()
        .request(method, base_url()?.join(path)?)
        .bearer_auth(token);
    if let Some(target) = target {
        req = req.header("OpenStack-Target", target);
    }
    if let Some(body) = body {
        req = req.json(&body);
    }
    let rsp = req.send().await?;
    let status = rsp.status();
    Ok((status, rsp.json().await.unwrap_or(Value::Null)))
}

fn other_target_for(domain_id: &str) -> String {
    format!(r#"domain="{domain_id}""#)
}

/// A domain manager manages the users and groups of the domain with a token
/// that names no scope: the resource says where it sits.
#[tokio::test]
#[traced_test]
async fn test_scopeless_manager_manages_users_and_groups() -> Result<()> {
    use reqwest::Method;
    let domain_guard = create_ready_domain("placed").await?;
    let domain_id = domain_guard.id.clone();
    let other_guard = create_ready_domain("placed-other").await?;
    let other_id = other_guard.id.clone();
    let (user_id, username) = create_browser_user(&domain_id).await?;

    let roles = admin_call(Method::GET, "v3/roles?name=manager", None).await?;
    let manager_id = roles["roles"][0]["id"]
        .as_str()
        .ok_or_else(|| eyre!("`manager` role not found: {roles}"))?;
    admin_call(
        Method::PUT,
        &format!("v3/domains/{domain_id}/users/{user_id}/roles/{manager_id}"),
        None,
    )
    .await?;

    let provider_id = format!("placed-{}", Uuid::new_v4().simple());
    let (client_id, _) = register_client(
        &domain_id,
        &provider_id,
        vec![GrantType::DeviceCode],
        vec!["openid".to_string(), "openstack:api".to_string()],
        false,
    )
    .await?;
    let token = user_api_token(&domain_id, &client_id, &username, "openstack:api").await?;
    let domain_target = format!(r#"domain="{domain_id}""#);
    let name = || format!("placed-{}", Uuid::new_v4().simple());

    // Users: create, update, delete, without and with the header.
    for target in [None, Some(domain_target.as_str())] {
        let (status, body) = call_as(
            &token,
            Method::POST,
            "v3/users",
            target,
            Some(json!({"user": {"name": name(), "domain_id": domain_id}})),
        )
        .await?;
        assert_eq!(status, StatusCode::CREATED, "{target:?} {body}");
        let id = body["user"]["id"].as_str().ok_or_else(|| eyre!("{body}"))?;
        let path = format!("v3/users/{id}");
        let (status, body) = call_as(
            &token,
            Method::PATCH,
            &path,
            target,
            Some(json!({"user": {"description": "updated"}})),
        )
        .await?;
        assert_eq!(status, StatusCode::OK, "{target:?} {body}");
        let (status, body) = call_as(&token, Method::DELETE, &path, target, None).await?;
        assert_eq!(status, StatusCode::NO_CONTENT, "{target:?} {body}");
    }

    // Groups and their members.
    let (status, body) = call_as(
        &token,
        Method::POST,
        "v3/groups",
        None,
        Some(json!({"group": {"name": name(), "domain_id": domain_id}})),
    )
    .await?;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    let group_id = body["group"]["id"]
        .as_str()
        .ok_or_else(|| eyre!("{body}"))?;
    let group = format!("v3/groups/{group_id}");
    let member = format!("{group}/users/{user_id}");
    let (status, body) = call_as(&token, Method::GET, &group, None, None).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = call_as(
        &token,
        Method::GET,
        &format!("v3/groups?domain_id={domain_id}"),
        None,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = call_as(&token, Method::PUT, &member, None, None).await?;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");
    let (status, _) = call_as(&token, Method::HEAD, &member, None, None).await?;
    assert_eq!(status, StatusCode::NO_CONTENT);
    let (status, body) =
        call_as(&token, Method::GET, &format!("{group}/users"), None, None).await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["users"].as_array().map(Vec::len), Some(1), "{body}");
    let (status, body) = call_as(&token, Method::DELETE, &member, None, None).await?;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    // Role assignments of the domain and of its projects are read where the
    // resource sits.
    let project_id = create_project(&domain_id).await?;
    let (status, body) = call_as(
        &token,
        Method::GET,
        &format!("v3/domains/{domain_id}/users/{user_id}/roles"),
        None,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = call_as(
        &token,
        Method::GET,
        &format!("v3/projects/{project_id}/groups/{group_id}/roles"),
        None,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, _) = call_as(
        &token,
        Method::GET,
        &format!("v3/domains/{domain_id}/users/{user_id}/roles"),
        Some(&other_target_for(&other_id)),
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // The header may only agree with where the group sits, and the manager
    // holds nothing on another domain.
    let other_target = format!(r#"domain="{other_id}""#);
    let (status, _) = call_as(&token, Method::GET, &group, Some(&other_target), None).await?;
    assert!(
        [StatusCode::BAD_REQUEST, StatusCode::FORBIDDEN].contains(&status),
        "{status}"
    );
    let (status, _) = call_as(
        &token,
        Method::POST,
        "v3/groups",
        None,
        Some(json!({"group": {"name": name(), "domain_id": other_id}})),
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call_as(
        &token,
        Method::POST,
        "v3/users",
        None,
        Some(json!({"user": {"name": name(), "domain_id": other_id}})),
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let (status, body) = call_as(&token, Method::DELETE, &group, None, None).await?;
    assert_eq!(status, StatusCode::NO_CONTENT, "{body}");

    other_guard.delete().await?;
    domain_guard.delete().await?;
    Ok(())
}
