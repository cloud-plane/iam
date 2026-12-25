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
//! Tests of the approval gate with software security keys.
use std::io::Write;

use axum::{Extension, routing::any};
use cadf::{AuditChannelReceivers, CadfEvent};
use ed25519_dalek::{Signer, SigningKey};
use ssh_key::{
    Algorithm, HashAlg, LineEnding, PublicKey, Signature, SshSig,
    public::{Ed25519PublicKey, KeyData, SkEd25519},
};
use tempfile::NamedTempFile;
use tower::ServiceExt;

use openstack_keystone_api_types::v4::operator_approval::{ApprovalScope, SIGNATURE_NAMESPACE};

use super::signature::{SignatureError, load_operator_keys, verify};
use super::*;

const SVID: &str = "spiffe://example.org/keystone";
const APPLICATION: &str = "ssh:";
/// Touched and verified.
const UP_UV: u8 = 0x05;

struct SecurityKey(SigningKey);

impl SecurityKey {
    fn new(seed: u8) -> Self {
        Self(SigningKey::from_bytes(&[seed; 32]))
    }

    fn key_data(&self) -> KeyData {
        KeyData::SkEd25519(SkEd25519::new(
            Ed25519PublicKey(self.0.verifying_key().to_bytes()),
            APPLICATION,
        ))
    }

    fn public_line(&self) -> String {
        PublicKey::from(self.key_data())
            .to_openssh()
            .expect("encodes")
    }

    /// What `ssh-keygen -Y sign` produces for `message`.
    fn sign(&self, namespace: &str, message: &str, flags: u8) -> String {
        let signed = SshSig::signed_data(namespace, HashAlg::Sha512, message.as_bytes())
            .expect("signed data");
        let mut trailer = vec![flags];
        trailer.extend_from_slice(&7u32.to_be_bytes());
        let mut sk_message = Sha256::digest(APPLICATION.as_bytes()).to_vec();
        sk_message.extend_from_slice(&trailer);
        sk_message.extend_from_slice(&Sha256::digest(&signed));
        let mut data = self.0.sign(&sk_message).to_bytes().to_vec();
        data.extend_from_slice(&trailer);
        SshSig::new(
            self.key_data(),
            namespace,
            HashAlg::Sha512,
            Signature::new(Algorithm::SkEd25519, data).expect("signature"),
        )
        .expect("sshsig")
        .to_pem(LineEnding::LF)
        .expect("pem")
    }

    /// Sign a challenge line the way an operator does.
    fn approve(&self, line: &str) -> String {
        self.sign(SIGNATURE_NAMESPACE, &format!("{line}\n"), UP_UV)
    }
}

fn keys_file(content: &str) -> NamedTempFile {
    let mut file = NamedTempFile::new().expect("temp file");
    file.write_all(content.as_bytes()).expect("write");
    file
}

fn alice_file(key: &SecurityKey) -> NamedTempFile {
    keys_file(&format!("# operators\nalice {}\n", key.public_line()))
}

fn app(file: &NamedTempFile) -> Router {
    audited_app(file, AuditDispatcher::disabled("node"))
}

fn audited_app(file: &NamedTempFile, audit: Arc<AuditDispatcher>) -> Router {
    let config = OperatorApprovalSection {
        enabled: true,
        operator_keys_file: file.path().to_path_buf(),
        require_protected_keys_file: false,
        ..Default::default()
    };
    let inner = Router::new().fallback(any(
        |operator: Option<Extension<ApprovedOperator>>, body: String| async move {
            format!("{}:{body}", operator.map(|o| o.0.name).unwrap_or_default())
        },
    ));
    guard(inner, &config, audit)
        .into_router()
        .layer(Extension(SpiffeId::new(SVID).expect("svid")))
}

async fn send(
    app: &Router,
    method: &str,
    path: &str,
    approval: Option<&str>,
    body: String,
) -> (StatusCode, String) {
    let mut request = Request::builder().method(method).uri(path);
    if let Some(approval) = approval {
        request = request.header(APPROVAL_HEADER, approval);
    }
    let response = app
        .clone()
        .oneshot(request.body(Body::from(body)).expect("request"))
        .await
        .expect("infallible");
    let status = response.status();
    let body = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .expect("body");
    (status, String::from_utf8_lossy(&body).into_owned())
}

async fn challenge(app: &Router, intent: ApprovalIntent) -> ChallengeResponse {
    let body = serde_json::to_string(&ChallengeRequest { intent }).expect("json");
    let (status, body) = send(app, "POST", CHALLENGES_PATH, None, body).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    serde_json::from_str(&body).expect("challenge")
}

async fn submit(app: &Router, challenge_id: &str, signature: String) -> (StatusCode, String) {
    let body = serde_json::to_string(&ApprovalRequest {
        challenge_id: challenge_id.to_string(),
        signature,
    })
    .expect("json");
    send(app, "POST", APPROVALS_PATH, None, body).await
}

async fn approve(app: &Router, key: &SecurityKey, intent: ApprovalIntent) -> String {
    let issued = challenge(app, intent).await;
    let (status, body) = submit(app, &issued.challenge_id, key.approve(&issued.challenge)).await;
    assert_eq!(status, StatusCode::CREATED, "{body}");
    serde_json::from_str::<ApprovalResponse>(&body)
        .expect("approval")
        .approval_id
}

fn request_intent(method: &str, path: &str, body: &str) -> ApprovalIntent {
    ApprovalIntent::Request {
        method: method.into(),
        path: path.into(),
        body_sha256: Sha256::digest(body.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect(),
    }
}

#[tokio::test]
async fn request_without_approval_is_rejected() {
    let key = SecurityKey::new(1);
    let file = alice_file(&key);
    let app = app(&file);
    for approval in [None, Some("made-up")] {
        let (status, _) = send(&app, "GET", "/v3/services", approval, String::new()).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn disabled_gate_passes_requests_and_serves_no_endpoints() {
    let inner = Router::new().route("/x", any(|| async { "ok" }));
    let app = guard(
        inner,
        &OperatorApprovalSection::default(),
        AuditDispatcher::disabled("node"),
    )
    .into_router();
    let (status, _) = send(&app, "DELETE", "/x", None, String::new()).await;
    assert_eq!(status, StatusCode::OK);
    let (status, _) = send(&app, "POST", CHALLENGES_PATH, None, String::new()).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn session_approval_covers_its_scope_only() {
    let key = SecurityKey::new(1);
    let file = alice_file(&key);
    let app = app(&file);
    let id = approve(
        &app,
        &key,
        ApprovalIntent::Session {
            scope: ApprovalScope::Catalog,
        },
    )
    .await;

    for _ in 0..2 {
        let (status, body) = send(&app, "POST", "/v3/services", Some(&id), "s".into()).await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "alice:s"));
    }
    for (method, path) in [("DELETE", "/v3/services/s1"), ("GET", "/v3/credentials")] {
        let (status, _) = send(&app, method, path, Some(&id), String::new()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path}");
    }
}

#[tokio::test]
async fn request_approval_is_bound_and_single_use() {
    let key = SecurityKey::new(1);
    let file = alice_file(&key);
    let app = app(&file);
    let id = approve(&app, &key, request_intent("POST", "/v3/x", "body")).await;

    for (method, path, body) in [
        ("PUT", "/v3/x", "body"),
        ("POST", "/v3/x?a=1", "body"),
        ("POST", "/v3/x", "other"),
    ] {
        let (status, _) = send(&app, method, path, Some(&id), body.into()).await;
        assert_eq!(status, StatusCode::FORBIDDEN, "{method} {path} {body}");
    }
    let (status, body) = send(&app, "POST", "/v3/x", Some(&id), "body".into()).await;
    assert_eq!((status, body.as_str()), (StatusCode::OK, "alice:body"));
    let (status, _) = send(&app, "POST", "/v3/x", Some(&id), "body".into()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn approval_of_another_client_is_refused() {
    let key = SecurityKey::new(1);
    let file = alice_file(&key);
    let gate = Gate::new(
        &OperatorApprovalSection {
            enabled: true,
            operator_keys_file: file.path().to_path_buf(),
            require_protected_keys_file: false,
            ..Default::default()
        },
        AuditDispatcher::disabled("node"),
    );
    gate.lock().approvals.insert(
        "id".into(),
        Approval {
            intent: ApprovalIntent::Session {
                scope: ApprovalScope::Catalog,
            },
            operator: ApprovedOperator {
                name: "alice".into(),
                fingerprint: "SHA256:x".into(),
            },
            svid: "spiffe://example.org/other".into(),
            expires_at: expiry(60),
        },
    );
    let mut request = Request::builder()
        .uri("/v3/services")
        .header(APPROVAL_HEADER, "id")
        .body(Body::empty())
        .expect("request");
    request
        .extensions_mut()
        .insert(SpiffeId::new(SVID).expect("svid"));
    assert!(
        authorize(&gate, &Method::GET, "/v3/services", request)
            .await
            .is_err()
    );
}

const MAPPING: ApprovalIntent = ApprovalIntent::Session {
    scope: ApprovalScope::Mapping,
};

#[tokio::test]
async fn challenge_is_exchanged_once() {
    let key = SecurityKey::new(1);
    let file = alice_file(&key);
    let app = app(&file);
    let issued = challenge(&app, MAPPING).await;
    assert!(issued.challenge.contains("session scope=mapping"));
    assert!(issued.challenge.contains(SVID));
    // A mistyped signature does not burn the challenge.
    let (status, _) = submit(&app, &issued.challenge_id, "nonsense".into()).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let signature = key.approve(&issued.challenge);
    let (status, _) = submit(&app, &issued.challenge_id, signature.clone()).await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = submit(&app, &issued.challenge_id, signature).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn altered_or_foreign_challenge_is_refused() {
    let key = SecurityKey::new(1);
    let file = alice_file(&key);
    let app = app(&file);
    let issued = challenge(&app, MAPPING).await;
    // The signature matches the line, but the server never issued this intent.
    let altered = issued.challenge_id.replace("mapping", "oauth2");
    let line = issued.challenge.replace("mapping", "oauth2");
    let (status, _) = submit(&app, &altered, key.approve(&line)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    // Issued by another process.
    let other = challenge(&super::tests::app(&file), MAPPING).await;
    let (status, _) = submit(&app, &other.challenge_id, key.approve(&other.challenge)).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn unsigned_challenges_do_not_lock_operators_out() {
    let key = SecurityKey::new(1);
    let file = alice_file(&key);
    let app = app(&file);
    for _ in 0..2 * MAX_ENTRIES {
        challenge(&app, MAPPING).await;
    }
    approve(&app, &key, MAPPING).await;
}

#[tokio::test]
async fn removing_a_key_revokes_its_approvals() {
    let key = SecurityKey::new(1);
    let mut file = alice_file(&key);
    let app = app(&file);
    let id = approve(&app, &key, MAPPING).await;
    let path = "/v4/mappings/rulesets";
    let (status, _) = send(&app, "GET", path, Some(&id), String::new()).await;
    assert_eq!(status, StatusCode::OK);

    let content = format!("bob {}\n", SecurityKey::new(2).public_line());
    file.as_file().set_len(0).expect("truncate");
    std::io::Seek::rewind(&mut file).expect("rewind");
    file.write_all(content.as_bytes()).expect("write");
    let (status, _) = send(&app, "GET", path, Some(&id), String::new()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn approved_request_is_attributed_in_the_audit_context() {
    let key = SecurityKey::new(1);
    let file = alice_file(&key);
    let config = OperatorApprovalSection {
        enabled: true,
        operator_keys_file: file.path().to_path_buf(),
        require_protected_keys_file: false,
        ..Default::default()
    };
    let inner = Router::new().fallback(any(|| async {
        audit_context::operator().unwrap_or_default()
    }));
    let app = guard(inner, &config, AuditDispatcher::disabled("node"))
        .into_router()
        .layer(axum::middleware::from_fn(
            |request: Request, next: Next| async move {
                audit_context::AuditRequestContext::new(None, None)
                    .scope(next.run(request))
                    .await
            },
        ))
        .layer(Extension(SpiffeId::new(SVID).expect("svid")));
    let id = approve(&app, &key, MAPPING).await;
    let (_, body) = send(
        &app,
        "GET",
        "/v4/mappings/rulesets",
        Some(&id),
        String::new(),
    )
    .await;
    assert!(body.starts_with("operator:SHA256:"), "{body}");
}

#[cfg(unix)]
#[test]
fn service_user_must_not_control_the_keys_file() {
    use super::signature::service_can_replace as can;

    // euid, file owner, directory owner, directory writable
    assert!(!can(1000, 0, 0, false));
    assert!(can(1000, 1000, 0, false));
    assert!(can(1000, 0, 1000, false));
    assert!(can(1000, 0, 0, true));
    assert!(!can(0, 0, 0, true));
}

#[tokio::test]
async fn challenge_rejects_text_that_could_mislead() {
    let key = SecurityKey::new(1);
    let file = alice_file(&key);
    let app = app(&file);
    for path in [
        "/v3/x nonce=0",
        "/v3/x\nrequest",
        "relative",
        "/v3/\u{202e}x",
    ] {
        let body = serde_json::to_string(&ChallengeRequest {
            intent: request_intent("DELETE", path, ""),
        })
        .expect("json");
        let (status, _) = send(&app, "POST", CHALLENGES_PATH, None, body).await;
        assert_eq!(status, StatusCode::BAD_REQUEST, "{path:?}");
    }
}

#[test]
fn signature_requires_touch_and_user_verification() {
    let key = SecurityKey::new(1);
    let file = alice_file(&key);
    let keys = load_operator_keys(file.path(), false).expect("keys");
    let sign = |flags| key.sign(SIGNATURE_NAMESPACE, "c\n", flags);

    let operator = verify(&keys, "c", &sign(UP_UV)).expect("valid");
    assert_eq!(operator.name, "alice");
    assert!(operator.fingerprint.starts_with("SHA256:"));
    assert!(matches!(
        verify(&keys, "c", &sign(0x01)),
        Err(SignatureError::NotVerified)
    ));
    assert!(matches!(
        verify(&keys, "c", &sign(0x04)),
        Err(SignatureError::NotPresent)
    ));
}

#[test]
fn signature_is_bound_to_key_namespace_and_challenge() {
    let key = SecurityKey::new(1);
    let file = alice_file(&key);
    let keys = load_operator_keys(file.path(), false).expect("keys");

    for (signature, expected) in [
        (key.sign("git", "c\n", UP_UV), "verification"),
        (key.sign(SIGNATURE_NAMESPACE, "d\n", UP_UV), "verification"),
        (SecurityKey::new(2).approve("c"), "not an authorized"),
        (String::from("garbage"), "malformed"),
    ] {
        let error = verify(&keys, "c", &signature).expect_err(expected);
        assert!(error.to_string().contains(expected), "{error}");
    }
}

#[test]
fn keys_file_is_strict() {
    let key = SecurityKey::new(1);
    let line = key.public_line();
    let plain = PublicKey::from(KeyData::Ed25519(Ed25519PublicKey(
        key.0.verifying_key().to_bytes(),
    )))
    .to_openssh()
    .expect("encodes");
    for content in [
        String::new(),
        "alice".to_string(),
        format!("alice {plain}"),
        format!("alice {line}\nbob {line}"),
    ] {
        let file = keys_file(&content);
        assert!(
            load_operator_keys(file.path(), false).is_err(),
            "{content:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn keys_file_writable_by_others_is_refused() {
    use std::os::unix::fs::PermissionsExt;

    let file = alice_file(&SecurityKey::new(1));
    std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(0o666)).expect("chmod");
    assert!(load_operator_keys(file.path(), false).is_err());
}

const OPENSSH_CHALLENGE: &str = "iam-approve v1 cluster=test client=spiffe://example.org/keystone session scope=catalog nonce=000102030405060708090a0b0c0d0e0f expires=2030-01-01T00:00:00Z";

/// Output of OpenSSH 9.6 `ssh-keygen -Y sign` over [`OPENSSH_CHALLENGE`] with
/// its software security key provider (`regress/misc/sk-dummy`), for a key
/// generated with `-O verify-required` and one without.
#[test]
fn accepts_openssh_signatures() {
    let verified_key = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIIY1MJtljFEgB78jiXvv3cUFVUTyrEDFqsoAEcisSGpkAAAABHNzaDo= alice";
    let touch_key = "sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIP4jUXwl41TLScqBsrQg5MWZgdjhroSxLvAWftzBMgd5AAAABHNzaDo= alice";
    let verified_sig = "\
-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAEoAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAghjUwm2
WMUSAHvyOJe+/dxQVVRPKsQMWqygARyKxIamQAAAAEc3NoOgAAAAhpYW0tcm9vdAAAAAAA
AAAGc2hhNTEyAAAAZwAAABpzay1zc2gtZWQyNTUxOUBvcGVuc3NoLmNvbQAAAEDFgytyon
GqvKkN/IZ22xBhhdAPQKKbgSHTppBiUHt+PiKJ5j6RA8iBCPyQR+qgYa0PSZamHyK6xX/R
82AvrK0NBRI0Vng=
-----END SSH SIGNATURE-----";
    let touch_sig = "\
-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAEoAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAg/iNRfC
XjVMtJyoGytCDkxZmB2OGuhLEu8BZ+3MEyB3kAAAAEc3NoOgAAAAhpYW0tcm9vdAAAAAAA
AAAGc2hhNTEyAAAAZwAAABpzay1zc2gtZWQyNTUxOUBvcGVuc3NoLmNvbQAAAECsSU5twd
JsG/LwF+bhox29iG7RZsVoVg4p4SHk1z4mlAHyhFFLyrIqr+qL6VawWG8vZFq6ZtbJTgVy
yKylf9cJARI0Vng=
-----END SSH SIGNATURE-----";

    let file = keys_file(&format!("alice {verified_key}\nbob {touch_key}\n"));
    let keys = load_operator_keys(file.path(), false).expect("keys");
    let operator = verify(&keys, OPENSSH_CHALLENGE, verified_sig).expect("valid");
    assert_eq!(operator.name, "alice");
    assert!(matches!(
        verify(&keys, OPENSSH_CHALLENGE, touch_sig),
        Err(SignatureError::NotVerified)
    ));
}

/// The same for `-t ecdsa-sk` keys, whose signatures are encoded differently.
#[test]
fn accepts_openssh_ecdsa_signatures() {
    let verified_key = "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBOw+rQE4GrMH5LQBVTQXoejhVFkALMi+Ax3BKVUW/Fjhs36DlftSApRC45EJokg6JR4SySloj4jkflTMFimdjMcAAAAEc3NoOg== alice";
    let touch_key = "sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBKGcKtPafzSHAUvdZi05Tme74kM79SQm2Ez/j0QGLdqOxr5EAiJJk6RSsF/p0uqxFLPCDGZymuRftqA+0adweKwAAAAEc3NoOg== alice";
    let verified_sig = "\
-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAH8AAAAic2stZWNkc2Etc2hhMi1uaXN0cDI1NkBvcGVuc3NoLmNvbQ
AAAAhuaXN0cDI1NgAAAEEE7D6tATgaswfktAFVNBeh6OFUWQAsyL4DHcEpVRb8WOGzfoOV
+1IClELjkQmiSDolHhLJKWiPiOR+VMwWKZ2MxwAAAARzc2g6AAAACGlhbS1yb290AAAAAA
AAAAZzaGE1MTIAAAB3AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20A
AABIAAAAIC1Qh+W6JqqRtEMZ5d5aiUD3md+uUN9p5UB2DfemVF/LAAAAIBxuj6VnU99nj9
8drrXR08Pe4fdCyZQtfRHc3XaJ5gpFBRI0Vng=
-----END SSH SIGNATURE-----";
    let touch_sig = "\
-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAH8AAAAic2stZWNkc2Etc2hhMi1uaXN0cDI1NkBvcGVuc3NoLmNvbQ
AAAAhuaXN0cDI1NgAAAEEEoZwq09p/NIcBS91mLTlOZ7viQzv1JCbYTP+PRAYt2o7GvkQC
IkmTpFKwX+nS6rEUs8IMZnKa5F+2oD7Rp3B4rAAAAARzc2g6AAAACGlhbS1yb290AAAAAA
AAAAZzaGE1MTIAAAB5AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20A
AABKAAAAIQC1BPospO9yf2fZbNuEyzhigtSQhand5UjFSYn+SaZF8wAAACEA5F1f0N7wRy
tbBoXOZXvWR/uApYdGSWaBg8m4p8s3hsIBEjRWeA==
-----END SSH SIGNATURE-----";

    let file = keys_file(&format!("alice {verified_key}\nbob {touch_key}\n"));
    let keys = load_operator_keys(file.path(), false).expect("keys");
    let operator = verify(&keys, OPENSSH_CHALLENGE, verified_sig).expect("valid");
    assert_eq!(operator.name, "alice");
    assert!(matches!(
        verify(&keys, OPENSSH_CHALLENGE, touch_sig),
        Err(SignatureError::NotVerified)
    ));
}

fn recording_dispatcher() -> (Arc<AuditDispatcher>, AuditChannelReceivers) {
    AuditDispatcher::new("node", "boot".into(), Arc::from(b"key".as_slice()), 1)
}

/// `(action, outcome, reason, initiator, operator, target)` of a record.
fn summary(event: CadfEvent) -> serde_json::Value {
    let event = serde_json::to_value(&event).expect("event");
    serde_json::json!([
        event["action"],
        event["outcome"],
        event["reason"]["reasonCode"],
        event["initiator"]["id"],
        event["initiator"]["host"]["id"],
        event["target"]["id"],
    ])
}

#[tokio::test]
async fn grants_and_refusals_are_audited() {
    let key = SecurityKey::new(1);
    let file = alice_file(&key);
    let (audit, mut records) = recording_dispatcher();
    let app = audited_app(&file, audit);
    let operator = format!(
        "operator:{}",
        PublicKey::from(key.key_data()).fingerprint(HashAlg::Sha256)
    );

    let id = approve(
        &app,
        &key,
        ApprovalIntent::Session {
            scope: ApprovalScope::Catalog,
        },
    )
    .await;
    // Fail closed, so a grant is on the critical channel.
    assert_eq!(
        summary(records.critical.try_recv().expect("grant record")),
        serde_json::json!([
            "operator_approval/grant",
            "success",
            null,
            SVID,
            operator,
            "session/catalog"
        ])
    );

    // An approved request has no record of its own.
    let (status, _) = send(&app, "GET", "/v3/services", Some(&id), String::new()).await;
    assert_eq!(status, StatusCode::OK);
    assert!(records.perimeter.try_recv().is_err());

    let path = "/v3/credentials?user_id=alice";
    let (status, _) = send(&app, "GET", path, Some(&id), String::new()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        summary(records.perimeter.try_recv().expect("refusal record")),
        serde_json::json!([
            "operator_approval/authorize",
            "failure",
            "OutsideScope",
            SVID,
            operator,
            "request/GET/v3/credentials"
        ])
    );

    let (status, _) = send(&app, "DELETE", "/v3/users/u1", None, String::new()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        summary(records.perimeter.try_recv().expect("refusal record")),
        serde_json::json!([
            "operator_approval/authorize",
            "failure",
            "ApprovalRequired",
            SVID,
            null,
            "request/DELETE/v3/users/u1"
        ])
    );

    let issued = challenge(&app, request_intent("DELETE", "/v3/users/u1", "")).await;
    let other = SecurityKey::new(2).approve(&issued.challenge);
    let (status, _) = submit(&app, &issued.challenge_id, other).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(
        summary(records.perimeter.try_recv().expect("refusal record")),
        serde_json::json!([
            "operator_approval/grant",
            "failure",
            "SignatureRejected",
            SVID,
            null,
            "request/DELETE/v3/users/u1"
        ])
    );
    assert!(records.critical.try_recv().is_err());
}

#[tokio::test]
async fn no_approval_is_granted_without_its_audit_record() {
    let key = SecurityKey::new(1);
    let file = alice_file(&key);
    let (audit, records) = recording_dispatcher();
    drop(records);
    let app = audited_app(&file, audit);
    let issued = challenge(&app, request_intent("GET", "/v3/services", "")).await;
    let (status, body) = submit(&app, &issued.challenge_id, key.approve(&issued.challenge)).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert!(!body.contains("approval_id"));
}
