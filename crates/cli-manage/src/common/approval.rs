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
//! # Operator approval of admin requests (ADR 0050)
use std::io::{self, BufRead, Write};

use color_eyre::eyre::{WrapErr, eyre};
use eyre::Result;
use reqwest::{Client, Method, StatusCode, Url};
use serde::Serialize;
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};

use openstack_keystone_api_types::v4::operator_approval::{
    APPROVALS_PATH, ApprovalIntent, ApprovalRequest, ApprovalResponse, ApprovalScope,
    CHALLENGES_PATH, ChallengeRequest, ChallengeResponse, SIGNATURE_NAMESPACE,
};

/// Longest accepted pasted signature.
const MAX_SIGNATURE: usize = 8 * 1024;
const SIGNATURE_END: &str = "-----END SSH SIGNATURE-----";

/// What a command needs approved.
pub enum Intent {
    /// Requests within a scope.
    Session(ApprovalScope),
    /// Exactly one request.
    Request {
        method: Method,
        /// URL the command is going to call.
        url: String,
        /// Body exactly as it is going to be sent.
        body: Vec<u8>,
    },
}

impl Intent {
    /// One `DELETE` request.
    pub fn delete(url: String) -> Self {
        Self::Request {
            method: Method::DELETE,
            url,
            body: Vec::new(),
        }
    }

    /// One `POST` request without a body.
    pub fn post(url: String) -> Self {
        Self::Request {
            method: Method::POST,
            url,
            body: Vec::new(),
        }
    }

    /// One `PUT` request with a JSON body.
    pub fn put_json<T: Serialize>(url: String, body: &T) -> Result<Self> {
        Ok(Self::Request {
            method: Method::PUT,
            url,
            body: serde_json::to_vec(body)?,
        })
    }

    /// One `POST` request with a JSON body, serialized as
    /// `reqwest::RequestBuilder::json` does.
    pub fn post_json<T: Serialize>(url: String, body: &T) -> Result<Self> {
        Ok(Self::Request {
            method: Method::POST,
            url,
            body: serde_json::to_vec(body)?,
        })
    }

    fn to_api(&self) -> Result<ApprovalIntent> {
        Ok(match self {
            Self::Session(scope) => ApprovalIntent::Session { scope: *scope },
            Self::Request { method, url, body } => {
                let url = Url::parse(url).wrap_err("invalid request URL")?;
                let path = match url.query().filter(|q| !q.is_empty()) {
                    Some(query) => format!("{}?{query}", url.path()),
                    None => url.path().to_string(),
                };
                ApprovalIntent::Request {
                    method: method.to_string(),
                    path,
                    body_sha256: Sha256::digest(body)
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect(),
                }
            }
        })
    }
}

async fn post<B: Serialize, R: DeserializeOwned>(
    client: &Client,
    url: String,
    body: &B,
) -> Result<R> {
    let response = client.post(url).json(body).send().await?;
    let status = response.status();
    if status != StatusCode::CREATED {
        return Err(eyre!(
            "operator approval failed: {status} ({})",
            response.text().await.unwrap_or_default()
        ));
    }
    Ok(response.json().await?)
}

/// Ask the operator to sign a challenge and exchange the signature for an
/// approval ID.
///
/// The instructions deliberately do not include a command line containing
/// server data: the operator types their own command and pastes only data.
pub async fn obtain(
    client: &Client,
    base_url: &str,
    intent: &Intent,
    input: &mut (dyn BufRead + Send),
    output: &mut (dyn Write + Send),
) -> Result<ApprovalResponse> {
    let challenge: ChallengeResponse = post(
        client,
        format!("{base_url}{CHALLENGES_PATH}"),
        &ChallengeRequest {
            intent: intent.to_api()?,
        },
    )
    .await?;
    writeln!(
        output,
        "Operator approval required. On your own machine run:\n\n  \
         ssh-keygen -Y sign -f <your FIDO2 key> -n {SIGNATURE_NAMESPACE}\n\n\
         Enter the PIN when asked. Only then paste the line below, press Enter \
         and Ctrl-D,\nand touch the key. Check that the line says what you \
         intend to do.\n\n{}\n\nPaste the signature here:",
        challenge.challenge
    )?;
    output.flush()?;
    let signature = read_signature(input)?;
    post(
        client,
        format!("{base_url}{APPROVALS_PATH}"),
        &ApprovalRequest {
            challenge_id: challenge.challenge_id,
            signature,
        },
    )
    .await
}

fn read_signature(input: &mut (dyn BufRead + Send)) -> Result<String> {
    let mut signature = String::new();
    loop {
        let mut line = String::new();
        if input.read_line(&mut line)? == 0 {
            return Err(eyre!("no signature entered"));
        }
        let line = line.trim();
        signature.push_str(line);
        signature.push('\n');
        if line == SIGNATURE_END {
            return Ok(signature);
        }
        if signature.len() > MAX_SIGNATURE {
            return Err(eyre!("input is not an SSH signature"));
        }
    }
}

/// [`obtain`] on the terminal of this process.
pub async fn obtain_interactive(
    client: &Client,
    base_url: &str,
    intent: &Intent,
) -> Result<ApprovalResponse> {
    obtain(
        client,
        base_url,
        intent,
        &mut io::BufReader::new(io::stdin()),
        &mut io::stderr(),
    )
    .await
}

#[cfg(test)]
mod tests {
    use std::io::{BufReader, Cursor, Read};
    use std::sync::{Arc, Mutex};

    use axum::{Extension, Router};
    use ed25519_dalek::{Signer, SigningKey};
    use httpmock::MockServer;
    use serde_json::json;
    use ssh_key::{
        Algorithm, HashAlg, LineEnding, PublicKey, Signature, SshSig,
        public::{Ed25519PublicKey, KeyData, SkEd25519},
    };

    use openstack_keystone::server::operator_approval::guard;
    use openstack_keystone_api_types::v4::operator_approval::APPROVAL_HEADER;
    use openstack_keystone_config::OperatorApprovalSection;
    use openstack_keystone_core::common::SpiffeId;

    use super::*;

    #[test]
    fn request_intent_describes_the_request() {
        let intent = Intent::delete("https://localhost/v3/services/a%20b?".into())
            .to_api()
            .unwrap();
        assert_eq!(
            intent,
            ApprovalIntent::Request {
                method: "DELETE".into(),
                path: "/v3/services/a%20b".into(),
                body_sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
                    .into(),
            }
        );
    }

    #[test]
    fn signature_is_read_up_to_its_end() {
        let mut input =
            "-----BEGIN SSH SIGNATURE-----\r\nabc\n-----END SSH SIGNATURE-----\nrest\n".as_bytes();
        assert_eq!(
            read_signature(&mut input).unwrap(),
            "-----BEGIN SSH SIGNATURE-----\nabc\n-----END SSH SIGNATURE-----\n"
        );
        assert!(read_signature(&mut "abc\n".as_bytes()).is_err());
    }

    #[tokio::test]
    async fn obtain_submits_the_pasted_signature() {
        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(httpmock::Method::POST)
                .path(CHALLENGES_PATH)
                .json_body(json!({"intent": {"type": "session", "scope": "catalog"}}));
            then.status(201).json_body(json!({
                "challenge_id": "c1",
                "challenge": "iam-approve v1 test",
                "expires_at": "2030-01-01T00:00:00Z",
            }));
        });
        let approval = server.mock(|when, then| {
            when.method(httpmock::Method::POST)
                .path(APPROVALS_PATH)
                .json_body(json!({
                    "challenge_id": "c1",
                    "signature": "sig\n-----END SSH SIGNATURE-----\n",
                }));
            then.status(201).json_body(json!({
                "approval_id": "a1",
                "operator": "alice",
                "expires_at": "2030-01-01T00:00:00Z",
            }));
        });
        let mut output = Vec::new();

        let response = obtain(
            &crate::common::test_client(),
            &server.base_url(),
            &Intent::Session(ApprovalScope::Catalog),
            &mut "sig\n-----END SSH SIGNATURE-----\n".as_bytes(),
            &mut output,
        )
        .await
        .unwrap();

        approval.assert();
        assert_eq!(response.approval_id, "a1");
        assert!(
            String::from_utf8(output)
                .unwrap()
                .contains("iam-approve v1 test")
        );
    }

    /// Stands in for the operator: reads the challenge from the instructions
    /// and answers with a software security key signature.
    struct Operator {
        key: SigningKey,
        shown: Arc<Mutex<Vec<u8>>>,
        answer: Option<Cursor<Vec<u8>>>,
    }

    fn key_data(key: &SigningKey) -> KeyData {
        KeyData::SkEd25519(SkEd25519::new(
            Ed25519PublicKey(key.verifying_key().to_bytes()),
            "ssh:",
        ))
    }

    impl Operator {
        fn sign(&self) -> Vec<u8> {
            let shown = String::from_utf8(self.shown.lock().unwrap().clone()).unwrap();
            let line = shown
                .lines()
                .find(|l| l.starts_with("iam-approve "))
                .unwrap();
            let signed = SshSig::signed_data(
                SIGNATURE_NAMESPACE,
                HashAlg::Sha512,
                format!("{line}\n").as_bytes(),
            )
            .unwrap();
            // Touched and verified, counter 1.
            let trailer = [0x05, 0, 0, 0, 1];
            let mut message = Sha256::digest(b"ssh:").to_vec();
            message.extend_from_slice(&trailer);
            message.extend_from_slice(&Sha256::digest(&signed));
            let mut data = self.key.sign(&message).to_bytes().to_vec();
            data.extend_from_slice(&trailer);
            SshSig::new(
                key_data(&self.key),
                SIGNATURE_NAMESPACE,
                HashAlg::Sha512,
                Signature::new(Algorithm::SkEd25519, data).unwrap(),
            )
            .unwrap()
            .to_pem(LineEnding::LF)
            .unwrap()
            .into_bytes()
        }
    }

    impl Read for Operator {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.answer.is_none() {
                self.answer = Some(Cursor::new(self.sign()));
            }
            self.answer.as_mut().map_or(Ok(0), |a| a.read(buf))
        }
    }

    struct Shown(Arc<Mutex<Vec<u8>>>);

    impl Write for Shown {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// The CLI and the server must agree on what was approved.
    #[tokio::test]
    async fn approval_is_accepted_by_the_server() {
        let key = SigningKey::from_bytes(&[3; 32]);
        let mut keys_file = tempfile::NamedTempFile::new().unwrap();
        let public = PublicKey::from(key_data(&key)).to_openssh().unwrap();
        writeln!(keys_file, "alice {public}").unwrap();
        let config = OperatorApprovalSection {
            enabled: true,
            operator_keys_file: keys_file.path().to_path_buf(),
            require_protected_keys_file: false,
            ..Default::default()
        };
        let app = guard(
            Router::new().fallback(|| async { "done" }),
            &config,
            cadf::AuditDispatcher::disabled("node"),
        )
        .into_router()
        .layer(Extension(
            SpiffeId::new("spiffe://example.org/keystone").unwrap(),
        ));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let base = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        let client = crate::common::test_client();

        let body = json!({"emergency": true, "justification": "key leaked"});
        for (method, url, body) in [
            (Method::DELETE, format!("{base}/v3/services/a%20b"), None),
            (
                Method::POST,
                format!("{base}/v4/oauth2/d/rotate-signing-key"),
                Some(body),
            ),
        ] {
            let intent = match &body {
                Some(body) => Intent::post_json(url.clone(), body).unwrap(),
                None => Intent::delete(url.clone()),
            };
            let shown = Arc::new(Mutex::new(Vec::new()));
            let mut operator = BufReader::new(Operator {
                key: key.clone(),
                shown: Arc::clone(&shown),
                answer: None,
            });
            let approval = obtain(&client, &base, &intent, &mut operator, &mut Shown(shown))
                .await
                .unwrap();

            let mut request = client
                .request(method, url)
                .header(APPROVAL_HEADER, approval.approval_id);
            if let Some(body) = &body {
                request = request.json(body);
            }
            let response = request.send().await.unwrap();
            assert_eq!(response.status(), StatusCode::OK);
        }
    }
}
