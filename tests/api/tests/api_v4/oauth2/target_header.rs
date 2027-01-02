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

    // Grants are made and taken back on the domain and on its projects, for
    // users and groups, with roles read for the domain alone.
    let roles = admin_call(Method::GET, "v3/roles?name=reader", None).await?;
    let reader_id = roles["roles"][0]["id"]
        .as_str()
        .ok_or_else(|| eyre!("`reader` role not found: {roles}"))?;
    let (peer_id, _) = create_browser_user(&domain_id).await?;
    let grants = [
        format!("v3/domains/{domain_id}/users/{peer_id}/roles/{reader_id}"),
        format!("v3/domains/{domain_id}/groups/{group_id}/roles/{reader_id}"),
        format!("v3/projects/{project_id}/users/{peer_id}/roles/{reader_id}"),
        format!("v3/projects/{project_id}/groups/{group_id}/roles/{reader_id}"),
    ];
    for path in &grants {
        for target in [None, Some(domain_target.as_str())] {
            let (status, body) = call_as(&token, Method::PUT, path, target, None).await?;
            assert_eq!(
                status,
                StatusCode::NO_CONTENT,
                "PUT {path} {target:?} {body}"
            );
            let (status, _) = call_as(&token, Method::HEAD, path, target, None).await?;
            assert_eq!(status, StatusCode::NO_CONTENT, "HEAD {path} {target:?}");
            let (status, body) = call_as(&token, Method::DELETE, path, target, None).await?;
            assert_eq!(
                status,
                StatusCode::NO_CONTENT,
                "DELETE {path} {target:?} {body}"
            );
        }
    }
    // What a manager of the domain may not hand out: a role on another
    // domain, a grant that leaves the domain, or a role beyond `manager`,
    // `member` and `reader`.
    let (status, _) = call_as(
        &token,
        Method::PUT,
        &format!("v3/domains/{other_id}/users/{peer_id}/roles/{reader_id}"),
        None,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = call_as(
        &token,
        Method::PUT,
        &grants[0],
        Some(&other_target_for(&other_id)),
        None,
    )
    .await?;
    assert!(
        [StatusCode::BAD_REQUEST, StatusCode::FORBIDDEN].contains(&status),
        "{status}"
    );
    let admin_role = admin_call(Method::GET, "v3/roles?name=admin", None).await?;
    let admin_role_id = admin_role["roles"][0]["id"]
        .as_str()
        .ok_or_else(|| eyre!("`admin` role not found"))?;
    let (status, _) = call_as(
        &token,
        Method::PUT,
        &format!("v3/domains/{domain_id}/users/{peer_id}/roles/{admin_role_id}"),
        None,
        None,
    )
    .await?;
    assert_eq!(status, StatusCode::FORBIDDEN);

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

/// A credential to send a request with: a scoped token of the user, or its
/// scope-less `openstack:api` token with an `OpenStack-Target`.
enum Cred<'a> {
    Scoped(&'a str),
    Targeted(&'a str, &'a str),
}

async fn send_as(
    cred: &Cred<'_>,
    method: &reqwest::Method,
    path: &str,
    body: Option<&Value>,
) -> Result<(StatusCode, Value)> {
    let mut req = http_client().request(method.clone(), base_url()?.join(path)?);
    req = match cred {
        Cred::Scoped(token) => req.header("X-Auth-Token", *token),
        Cred::Targeted(token, target) => req.bearer_auth(token).header("OpenStack-Target", *target),
    };
    if let Some(body) = body {
        req = req.json(body);
    }
    let rsp = req.send().await?;
    let status = rsp.status();
    Ok((status, rsp.json().await.unwrap_or(Value::Null)))
}

/// A scoped token of the user, by password.
async fn scoped_token(domain_id: &str, username: &str, scope: Value) -> Result<String> {
    let rsp = http_client()
        .post(base_url()?.join("v3/auth/tokens")?)
        .json(&json!({"auth": {
            "identity": {"methods": ["password"], "password": {"user": {
                "name": username, "domain": {"id": domain_id}, "password": PASSWORD}}},
            "scope": scope,
        }}))
        .send()
        .await?;
    let status = rsp.status();
    rsp.headers()
        .get("X-Subject-Token")
        .and_then(|t| t.to_str().ok())
        .map(str::to_string)
        .ok_or_else(|| eyre!("no scoped token: {status}"))
}

/// What a request does, in order: `(method, path, body, captured id)`. `{id}`
/// stands for the id captured by the last step that captures.
type Step = (reqwest::Method, String, Option<Value>, bool);

fn steps(domain_id: &str, project_id: &str, user_id: &str, role_id: &str, tag: &str) -> Vec<Step> {
    use reqwest::Method;
    const GET: Method = Method::GET;
    const POST: Method = Method::POST;
    const PUT: Method = Method::PUT;
    const PATCH: Method = Method::PATCH;
    const DELETE: Method = Method::DELETE;
    let get = |path: String| (GET, path, None, false);
    let mut steps: Vec<Step> = vec![
        // Projects and domains.
        get(format!("v3/projects?domain_id={domain_id}")),
        get(format!("v3/projects/{project_id}")),
        get(format!("v3/domains/{domain_id}")),
        get("v3/domains".into()),
        (
            POST,
            "v3/projects".into(),
            Some(json!({"project": {"name": format!("parity-{tag}"), "domain_id": domain_id}})),
            true,
        ),
        get("v3/projects/{id}".into()),
        (
            PATCH,
            "v3/projects/{id}".into(),
            Some(json!({"project": {"description": "x"}})),
            false,
        ),
        (PUT, "v3/projects/{id}/tags/parity".into(), None, false),
        get("v3/projects/{id}/tags".into()),
        get("v4/projects/{id}/parents".into()),
        (DELETE, "v3/projects/{id}".into(), None, false),
        // Roles and assignments.
        get("v3/roles".into()),
        get(format!("v3/roles/{role_id}")),
        get(format!("v3/role_assignments?user.id={user_id}")),
        get("v3/role_inferences".into()),
        (
            POST,
            "v3/roles".into(),
            Some(json!({"role": {"name": format!("parity-{tag}")}})),
            false,
        ),
        // Users, credentials, trusts.
        get(format!("v3/users/{user_id}")),
        get(format!("v3/users/{user_id}/projects")),
        get(format!("v3/users/{user_id}/groups")),
        get(format!("v4/users/{user_id}")),
        // `v3/credentials` is not compared: a listing of secrets takes no
        // target below the system and needs `openstack:account`, so it answers
        // 400.
        get("v3/OS-TRUST/trusts".into()),
        get(format!("v3/users/{user_id}/application_credentials")),
        // Catalog and system resources.
        get("v3/services".into()),
        get("v3/endpoints".into()),
        get("v3/regions".into()),
        get("v3/policies".into()),
        (
            POST,
            "v3/regions".into(),
            Some(json!({"region": {"id": format!("parity-{tag}")}})),
            false,
        ),
        get("v3/limits".into()),
        get("v3/registered_limits".into()),
        get(format!("v3/domains/{domain_id}/config")),
        // Authentication helpers.
        get("v3/auth/projects".into()),
        get("v3/auth/domains".into()),
        get("v3/auth/catalog".into()),
        // Version 4.
        get(format!("v4/api-keys?domain_id={domain_id}")),
        get(format!("v4/mappings/rulesets?domain_id={domain_id}")),
        get("v4/federation/identity_providers".into()),
        get("v4/k8s_auth/instances".into()),
        get(format!("v4/scim_realms?domain_id={domain_id}")),
        get("v4/service-grants".into()),
        get("v4/tokens/restrictions".into()),
        get(format!("v4/oauth2/{domain_id}/clients")),
    ];
    steps.shrink_to_fit();
    steps
}

/// The items of the listings in a response, in a fixed order.
fn listed(body: &Value) -> Vec<String> {
    let mut items: Vec<String> = body
        .as_object()
        .into_iter()
        .flat_map(|o| o.values())
        .filter_map(Value::as_array)
        .flatten()
        .map(|item| item["id"].as_str().map_or(item.to_string(), str::to_string))
        .collect();
    items.sort();
    items
}

/// A scope-less token with the `OpenStack-Target` of the scope gets the
/// answers of a scoped token of the same roles, whatever the endpoint, and
/// the same items where a listing holds only what this test created.
/// Mismatches are listed with the full table.
#[tokio::test]
#[traced_test]
#[allow(clippy::print_stderr)]
async fn test_targeted_scopeless_token_answers_as_a_scoped_token() -> Result<()> {
    use reqwest::Method;
    let domain_guard = create_ready_domain("parity").await?;
    let domain_id = domain_guard.id.clone();
    let project_id = create_project(&domain_id).await?;
    let provider_id = format!("parity-{}", Uuid::new_v4().simple());
    let (client_id, _) = register_client(
        &domain_id,
        &provider_id,
        vec![GrantType::DeviceCode],
        vec!["openid".to_string(), "openstack:api".to_string()],
        false,
    )
    .await?;
    let role_id = |name: &'static str| async move {
        let roles = admin_call(Method::GET, &format!("v3/roles?name={name}"), None).await?;
        roles["roles"][0]["id"]
            .as_str()
            .map(str::to_string)
            .ok_or_else(|| eyre!("`{name}` role not found"))
    };
    let (manager, member, reader) = (
        role_id("manager").await?,
        role_id("member").await?,
        role_id("reader").await?,
    );

    // (persona, role, on a project?)
    let mut table = Vec::new();
    for (persona, role, on_project) in [
        ("manager", &manager, false),
        ("reader", &reader, false),
        ("member", &member, true),
    ] {
        let (user_id, username) = create_browser_user(&domain_id).await?;
        let (path, scope, target) = if on_project {
            (
                format!("v3/projects/{project_id}/users/{user_id}/roles/{role}"),
                json!({"project": {"id": project_id}}),
                format!(r#"project="{project_id}""#),
            )
        } else {
            (
                format!("v3/domains/{domain_id}/users/{user_id}/roles/{role}"),
                json!({"domain": {"id": domain_id}}),
                format!(r#"domain="{domain_id}""#),
            )
        };
        admin_call(Method::PUT, &path, None).await?;
        let scoped = scoped_token(&domain_id, &username, scope).await?;
        let api = user_api_token(&domain_id, &client_id, &username, "openstack:api").await?;

        // What the persona must reach, so that two tokens that are both
        // refused everywhere do not pass as equal.
        let reachable = match persona {
            "member" => vec![format!("GET v3/projects/{project_id}")],
            _ => vec![
                format!("GET v3/users/{user_id}"),
                format!("GET v3/projects?domain_id={domain_id}"),
            ],
        };

        // The same requests in the same order for both tokens.
        let mut seen = [Vec::new(), Vec::new()];
        for (at, cred) in [Cred::Scoped(&scoped), Cred::Targeted(&api, &target)]
            .iter()
            .enumerate()
        {
            let mut captured = String::new();
            for (method, path, body, capture) in steps(
                &domain_id,
                &project_id,
                &user_id,
                role,
                &format!("{persona}{at}"),
            ) {
                let path = path.replace("{id}", &captured);
                let (status, rsp) = send_as(cred, &method, &path, body.as_ref()).await?;
                if capture && status.is_success() {
                    captured = rsp["project"]["id"]
                        .as_str()
                        .unwrap_or_default()
                        .to_string();
                }
                let request = format!("{method} {path}");
                if reachable.contains(&request) {
                    assert_eq!(status, StatusCode::OK, "{persona} {at} {request} {rsp}");
                }
                // Other tests add to the global listings while this one runs.
                let own = path.contains(&domain_id)
                    || path.contains(&user_id)
                    || ["v3/auth/projects", "v3/auth/domains"].contains(&path.as_str());
                let items = if own && method == Method::GET && status.is_success() {
                    listed(&rsp)
                } else {
                    Vec::new()
                };
                seen[at].push((request, status.as_u16(), items));
            }
        }
        let [scoped, targeted] = seen;
        for (scoped, targeted) in scoped.into_iter().zip(targeted) {
            table.push((persona, scoped, targeted));
        }
    }

    let normal = |request: &str| {
        // Created ids differ between the two tokens.
        request
            .split('/')
            .map(|s| if s.len() == 32 { "{id}" } else { s })
            .collect::<Vec<_>>()
            .join("/")
    };
    let mut report = String::new();
    let mut mismatches = 0;
    for (persona, (request, scoped, scoped_items), (_, targeted, targeted_items)) in &table {
        let flag = if scoped == targeted && scoped_items == targeted_items {
            "  "
        } else {
            mismatches += 1;
            "!!"
        };
        report.push_str(&format!(
            "{flag} {persona:<8} {:<80} scoped {scoped} ({}) targeted {targeted} ({})\n",
            normal(request),
            scoped_items.len(),
            targeted_items.len()
        ));
    }
    eprintln!("{report}");
    domain_guard.delete().await?;
    assert_eq!(
        mismatches, 0,
        "targeted and scoped tokens differ:\n{report}"
    );
    Ok(())
}
