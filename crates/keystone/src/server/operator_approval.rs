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
// Crypto inventory: OPS-1; see doc/src/contributor/crypto-inventory.md
//! # Operator approval of admin interface requests (ADR 0050)
//!
//! SPIFFE mTLS on the admin Unix socket identifies the workload running the
//! admin CLI, not the person using it. When `[operator_approval]` is enabled
//! every request on that listener must additionally carry an approval, which
//! is obtained by signing a server issued challenge with an operator's FIDO2
//! backed SSH key.
//!
//! Unsigned challenges are not stored: the challenge ID carries them under a
//! MAC, so that a client cannot fill up a table and lock operators out.
//!
//! All state is in memory and local to the node: the CLI talks to the daemon
//! on the same host, nothing has to survive a restart and approvals keep
//! working without Raft quorum or a database.
use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};

use axum::{
    Json, Router,
    body::Body,
    extract::{DefaultBodyLimit, Request, State},
    http::{Method, StatusCode},
    middleware::{self, Next},
    response::{IntoResponse, Response},
    routing::post,
};
use cadf::AuditDispatcher;
use chrono::{DateTime, TimeDelta, Utc};
use hmac::{Hmac, KeyInit, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{error, info, warn};

use openstack_keystone_api_types::v4::operator_approval::{
    APPROVAL_HEADER, APPROVALS_PATH, ApprovalIntent, ApprovalRequest, ApprovalResponse,
    CHALLENGES_PATH, ChallengeRequest, ChallengeResponse,
};
use openstack_keystone_config::OperatorApprovalSection;
use openstack_keystone_core::audit_context;
use openstack_keystone_core::common::SpiffeId;

mod audit;
mod scope;
mod signature;

pub use scope::covers as scope_covers;

#[cfg(test)]
mod tests;

/// Upper bound of used challenges and of live approvals. Only valid operator
/// signatures add entries.
const MAX_ENTRIES: usize = 256;
/// Largest request body that can be approved as a single request.
const MAX_APPROVED_BODY: usize = 2 * 1024 * 1024;
/// Longest path that is put into a challenge.
const MAX_PATH: usize = 1024;

/// The operator who approved a request; a request extension.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ApprovedOperator {
    /// Name from the operator keys file.
    pub name: String,
    /// `SHA256:...` fingerprint of the signing key.
    pub fingerprint: String,
}

impl ApprovedOperator {
    /// Identifier recorded in audit records. Names may be personal data, so
    /// only the key fingerprint is used.
    #[must_use]
    pub fn audit_id(&self) -> String {
        format!("operator:{}", self.fingerprint)
    }
}

/// An unsigned challenge, carried by the client inside the challenge ID.
#[derive(Deserialize, Serialize)]
struct Challenge {
    intent: ApprovalIntent,
    line: String,
    svid: String,
    expires_at: DateTime<Utc>,
}

struct Approval {
    intent: ApprovalIntent,
    operator: ApprovedOperator,
    svid: String,
    expires_at: DateTime<Utc>,
}

#[derive(Default)]
struct Store {
    /// Challenges that were already exchanged, by MAC, until they expire.
    used: HashMap<String, DateTime<Utc>>,
    approvals: HashMap<String, Approval>,
}

impl Store {
    fn purge(&mut self, now: DateTime<Utc>) {
        self.used.retain(|_, expires_at| *expires_at > now);
        self.approvals.retain(|_, a| a.expires_at > now);
    }
}

#[derive(Clone)]
struct Gate {
    config: Arc<OperatorApprovalSection>,
    /// MAC key of the challenge IDs; lives as long as the process.
    key: Arc<[u8; 32]>,
    store: Arc<Mutex<Store>>,
    audit: Arc<AuditDispatcher>,
}

impl Gate {
    fn new(config: &OperatorApprovalSection, audit: Arc<AuditDispatcher>) -> Self {
        Self {
            config: Arc::new(config.clone()),
            key: Arc::new(rand::random()),
            store: Arc::default(),
            audit,
        }
    }

    /// Record a refusal, best effort: refusals can be provoked at will and
    /// must not be able to fill up the fail-closed channel.
    fn record_refusal(&self, action: &str, subject: audit::Subject<'_>, reason: &'static str) {
        self.audit
            .dispatch(audit::record(&self.audit, action, subject, Some(reason)));
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Store> {
        let mut store = self.store.lock().unwrap_or_else(PoisonError::into_inner);
        store.purge(Utc::now());
        store
    }

    fn keys(&self) -> Result<Vec<signature::OperatorKey>, signature::SignatureError> {
        signature::load_operator_keys(
            &self.config.operator_keys_file,
            self.config.require_protected_keys_file,
        )
    }

    fn mac(&self, payload: &str) -> Option<Hmac<Sha256>> {
        let mut mac = Hmac::<Sha256>::new_from_slice(self.key.as_slice()).ok()?;
        mac.update(payload.as_bytes());
        Some(mac)
    }

    /// The challenge ID: `<hex MAC>.<challenge as JSON>`.
    fn seal(&self, challenge: &Challenge) -> Option<String> {
        let payload = serde_json::to_string(challenge).ok()?;
        let tag = hex(&self.mac(&payload)?.finalize().into_bytes());
        Some(format!("{tag}.{payload}"))
    }

    /// The MAC and content of a challenge ID this process issued and that has
    /// not expired.
    fn open<'a>(&self, challenge_id: &'a str) -> Option<(&'a str, Challenge)> {
        let (tag, payload) = challenge_id.split_once('.')?;
        self.mac(payload)?.verify_slice(&unhex(tag)?).ok()?;
        let challenge: Challenge = serde_json::from_str(payload).ok()?;
        (challenge.expires_at > Utc::now()).then_some((tag, challenge))
    }
}

/// The admin listener's application. Only [`guard`] creates one, so that the
/// admin listener cannot be started without the gate.
pub struct AdminApp(Router);

impl AdminApp {
    /// Apply further layers around the gated application.
    #[must_use]
    pub fn map(self, f: impl FnOnce(Router) -> Router) -> Self {
        Self(f(self.0))
    }

    /// Like [`AdminApp::map`], for a step that can fail.
    pub fn try_map<E>(self, f: impl FnOnce(Router) -> Result<Router, E>) -> Result<Self, E> {
        f(self.0).map(Self)
    }

    /// The application to serve on the admin listener.
    pub fn into_router(self) -> Router {
        self.0
    }
}

/// Gate the admin listener's application. It is left unchanged unless
/// approvals are enabled.
///
/// Apply logging and metrics layers to the result, so that they see refused
/// requests too.
pub fn guard(
    app: Router,
    config: &OperatorApprovalSection,
    audit: Arc<AuditDispatcher>,
) -> AdminApp {
    if !config.enabled {
        return AdminApp(app);
    }
    let gate = Gate::new(config, audit);
    // A broken key list rejects every approval; say so at start-up.
    match gate.keys() {
        Ok(keys) => info!(operators = keys.len(), "operator approval is required"),
        Err(e) => error!("operator approval is required but cannot be granted: {e}"),
    }
    let endpoints = Router::new()
        .route(CHALLENGES_PATH, post(create_challenge))
        .route(APPROVALS_PATH, post(create_approval))
        .layer(DefaultBodyLimit::max(16 * 1024))
        .with_state(gate.clone());
    AdminApp(
        app.merge(endpoints)
            .layer(middleware::from_fn_with_state(gate, require_approval)),
    )
}

fn reject(status: StatusCode, message: &str) -> Response {
    (
        status,
        Json(serde_json::json!({"error": {"code": status.as_u16(), "message": message}})),
    )
        .into_response()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if !text.len().is_multiple_of(2) || !text.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i + 2)?, 16).ok())
        .collect()
}

fn random_hex<const N: usize>() -> String {
    hex(&rand::random::<[u8; N]>())
}

fn expiry(ttl: u32) -> DateTime<Utc> {
    Utc::now() + TimeDelta::seconds(i64::from(ttl))
}

/// Reject anything that could make the challenge line read differently from
/// what is enforced.
fn validate_intent(intent: &ApprovalIntent) -> Result<(), &'static str> {
    let ApprovalIntent::Request {
        method,
        path,
        body_sha256,
    } = intent
    else {
        return Ok(());
    };
    if !["GET", "HEAD", "POST", "PUT", "PATCH", "DELETE"].contains(&method.as_str()) {
        return Err("unsupported method");
    }
    if !path.starts_with('/')
        || path.len() > MAX_PATH
        || !path.chars().all(|c| c.is_ascii_graphic() && c != '"')
    {
        return Err("invalid path");
    }
    if body_sha256.len() != 64
        || !body_sha256
            .chars()
            .all(|c| matches!(c, '0'..='9' | 'a'..='f'))
    {
        return Err("invalid body_sha256");
    }
    Ok(())
}

fn challenge_line(
    cluster: &str,
    svid: &str,
    intent: &ApprovalIntent,
    expires_at: DateTime<Utc>,
) -> String {
    let what = match intent {
        ApprovalIntent::Session { scope } => format!("session scope={scope}"),
        ApprovalIntent::Request {
            method,
            path,
            body_sha256,
        } => format!("request {method} {path} body=sha256:{body_sha256}"),
    };
    format!(
        "iam-approve v1 cluster={cluster} client={svid} {what} nonce={} expires={}",
        random_hex::<16>(),
        expires_at.format("%Y-%m-%dT%H:%M:%SZ")
    )
}

fn client_svid(request: &Request) -> Option<String> {
    request
        .extensions()
        .get::<SpiffeId>()
        .map(ToString::to_string)
}

async fn create_challenge(State(gate): State<Gate>, request: Request) -> Response {
    let Some(svid) = client_svid(&request) else {
        return reject(StatusCode::UNAUTHORIZED, "no client SVID");
    };
    let Ok(body) = axum::body::to_bytes(request.into_body(), 16 * 1024).await else {
        return reject(StatusCode::PAYLOAD_TOO_LARGE, "request too large");
    };
    let Ok(ChallengeRequest { intent }) = serde_json::from_slice(&body) else {
        return reject(StatusCode::BAD_REQUEST, "invalid challenge request");
    };
    if let Err(message) = validate_intent(&intent) {
        return reject(StatusCode::BAD_REQUEST, message);
    }
    let expires_at = expiry(gate.config.challenge_ttl);
    let line = challenge_line(&gate.config.cluster_name, &svid, &intent, expires_at);
    let challenge = Challenge {
        intent,
        line: line.clone(),
        svid,
        expires_at,
    };
    let Some(challenge_id) = gate.seal(&challenge) else {
        return reject(
            StatusCode::INTERNAL_SERVER_ERROR,
            "cannot create a challenge",
        );
    };
    (
        StatusCode::CREATED,
        Json(ChallengeResponse {
            challenge_id,
            challenge: line,
            expires_at,
        }),
    )
        .into_response()
}

async fn create_approval(State(gate): State<Gate>, request: Request) -> Response {
    let Some(svid) = client_svid(&request) else {
        gate.record_refusal(audit::GRANT, audit::Subject::default(), "NoClientSvid");
        return reject(StatusCode::UNAUTHORIZED, "no client SVID");
    };
    let Ok(body) = axum::body::to_bytes(request.into_body(), 16 * 1024).await else {
        return reject(StatusCode::PAYLOAD_TOO_LARGE, "request too large");
    };
    let Ok(submitted) = serde_json::from_slice::<ApprovalRequest>(&body) else {
        return reject(StatusCode::BAD_REQUEST, "invalid approval request");
    };
    let mut subject = audit::Subject {
        svid: Some(&svid),
        ..Default::default()
    };
    let opened = gate.open(&submitted.challenge_id);
    let Some((tag, challenge)) = opened.filter(|(_, c)| c.svid == svid) else {
        warn!(%svid, "operator approval refused: unknown or expired challenge");
        gate.record_refusal(audit::GRANT, subject, "UnknownChallenge");
        return reject(StatusCode::UNAUTHORIZED, "unknown or expired challenge");
    };
    let target = audit::intent_target(&challenge.intent);
    subject.target = Some(&target);
    let operator = gate
        .keys()
        .and_then(|keys| signature::verify(&keys, &challenge.line, &submitted.signature));
    let operator = match operator {
        Ok(operator) => operator,
        Err(e) => {
            warn!(%svid, challenge = %challenge.line, "operator approval refused: {e}");
            gate.record_refusal(audit::GRANT, subject, "SignatureRejected");
            return reject(StatusCode::UNAUTHORIZED, &e.to_string());
        }
    };
    let approval_id = random_hex::<32>();
    let expires_at = expiry(gate.config.approval_ttl);
    let name = operator.name.clone();
    let fingerprint = operator.fingerprint.clone();
    let audit_id = operator.audit_id();
    subject.operator = Some(&audit_id);
    let stored = {
        let mut store = gate.lock();
        // A challenge is exchanged once.
        if store.used.contains_key(tag) {
            Err((
                "ChallengeReused",
                StatusCode::UNAUTHORIZED,
                "unknown or expired challenge",
            ))
        } else if store.approvals.len() >= MAX_ENTRIES || store.used.len() >= MAX_ENTRIES {
            Err((
                "TooManyApprovals",
                StatusCode::TOO_MANY_REQUESTS,
                "too many live approvals",
            ))
        } else {
            store.used.insert(tag.to_string(), challenge.expires_at);
            store.approvals.insert(
                approval_id.clone(),
                Approval {
                    intent: challenge.intent,
                    operator,
                    svid: svid.clone(),
                    expires_at,
                },
            );
            Ok(())
        }
    };
    if let Err((reason, status, message)) = stored {
        warn!(%svid, challenge = %challenge.line, "operator approval refused: {message}");
        gate.record_refusal(audit::GRANT, subject, reason);
        return reject(status, message);
    }
    // Fail closed: nobody learns the approval ID unless it is on record.
    let event = audit::record(&gate.audit, audit::GRANT, subject, None);
    if gate.audit.dispatch_critical(event).await.is_err() {
        gate.lock().approvals.remove(&approval_id);
        error!("operator approval refused: the audit channel is dead");
        return reject(StatusCode::SERVICE_UNAVAILABLE, "auditing is unavailable");
    }
    info!(
        operator = %name,
        %fingerprint,
        challenge = %challenge.line,
        "operator approval granted"
    );
    (
        StatusCode::CREATED,
        Json(ApprovalResponse {
            approval_id,
            operator: name,
            expires_at,
        }),
    )
        .into_response()
}

async fn require_approval(State(gate): State<Gate>, request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let path = request
        .uri()
        .path_and_query()
        .map(|p| p.as_str().trim_end_matches('?').to_string())
        .unwrap_or_default();
    // Asking for and granting an approval cannot require one.
    if method == Method::POST && (path == CHALLENGES_PATH || path == APPROVALS_PATH) {
        return next.run(request).await;
    }
    let svid = client_svid(&request);
    match authorize(&gate, &method, &path, request).await {
        Ok(request) => next.run(request).await,
        Err(Refusal {
            reason,
            message,
            operator,
        }) => {
            warn!(%method, %path, reason = message, "admin request rejected: no valid operator approval");
            let target = audit::request_target(method.as_str(), &path);
            let subject = audit::Subject {
                svid: svid.as_deref(),
                operator: operator.as_deref(),
                target: Some(&target),
            };
            gate.record_refusal(audit::AUTHORIZE, subject, reason);
            reject(StatusCode::FORBIDDEN, message)
        }
    }
}

/// Why a request did not pass the gate.
struct Refusal {
    /// Reason code of the audit record.
    reason: &'static str,
    /// Text returned to the client.
    message: &'static str,
    /// Audit identifier of the operator whose approval was presented.
    operator: Option<String>,
}

impl Refusal {
    fn new(reason: &'static str, message: &'static str) -> Self {
        Self {
            reason,
            message,
            operator: None,
        }
    }

    fn unknown_approval() -> Self {
        Self::new("UnknownApproval", "operator approval is unknown or expired")
    }
}

/// Check the approval of a request and attach the operator to it.
async fn authorize(
    gate: &Gate,
    method: &Method,
    path: &str,
    request: Request,
) -> Result<Request, Refusal> {
    let svid =
        client_svid(&request).ok_or_else(|| Refusal::new("NoClientSvid", "no client SVID"))?;
    let approval_id = request
        .headers()
        .get(APPROVAL_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .ok_or_else(|| Refusal::new("ApprovalRequired", "operator approval required"))?;
    let (intent, operator) = gate
        .lock()
        .approvals
        .get(&approval_id)
        .filter(|a| a.svid == svid)
        .map(|a| (a.intent.clone(), a.operator.clone()))
        .ok_or_else(Refusal::unknown_approval)?;
    let by_operator = |reason, message| Refusal {
        operator: Some(operator.audit_id()),
        ..Refusal::new(reason, message)
    };
    // Removing a key also revokes what it approved.
    let listed = gate
        .keys()
        .is_ok_and(|keys| signature::is_listed(&keys, &operator.fingerprint));
    if !listed {
        gate.lock().approvals.remove(&approval_id);
        return Err(by_operator(
            "KeyRevoked",
            "the operator key is no longer authorized",
        ));
    }

    let (mut parts, body) = request.into_parts();
    let (body, single_use) = match intent {
        ApprovalIntent::Session { scope } => {
            if !scope::covers(scope, method, path) {
                return Err(by_operator(
                    "OutsideScope",
                    "request is outside of the approved scope",
                ));
            }
            (body, false)
        }
        ApprovalIntent::Request {
            method: approved_method,
            path: approved_path,
            body_sha256,
        } => {
            if approved_method != method.as_str() || approved_path != path {
                return Err(by_operator(
                    "RequestMismatch",
                    "request differs from the approved one",
                ));
            }
            let bytes = axum::body::to_bytes(body, MAX_APPROVED_BODY)
                .await
                .map_err(|_| by_operator("BodyUnreadable", "request body cannot be verified"))?;
            let digest: String = Sha256::digest(&bytes)
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect();
            if digest != body_sha256 {
                return Err(by_operator(
                    "BodyMismatch",
                    "request body differs from the approved one",
                ));
            }
            (Body::from(bytes), true)
        }
    };

    let operator = {
        let mut store = gate.lock();
        // Taken under the lock, so that two concurrent copies of a request
        // cannot both use a single-request approval.
        if single_use {
            store.approvals.remove(&approval_id).map(|a| a.operator)
        } else {
            store
                .approvals
                .get(&approval_id)
                .map(|a| a.operator.clone())
        }
    }
    .ok_or_else(Refusal::unknown_approval)?;

    info!(
        operator = %operator.name,
        fingerprint = %operator.fingerprint,
        %method,
        %path,
        "admin request approved by operator"
    );
    // The header is a bearer secret; nothing further down needs it.
    parts.headers.remove(APPROVAL_HEADER);
    audit_context::record_operator(operator.audit_id());
    parts.extensions.insert(operator);
    Ok(Request::from_parts(parts, body))
}
