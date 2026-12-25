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
//! Keeps the commands and the approval scopes of the server (ADR 0050) in
//! step: a mock server behind a check that each request is in the scope the
//! command asks to have approved.

use std::ops::Deref;
use std::sync::{Arc, Mutex, PoisonError};

use axum::Router;
use axum::body::{Body, to_bytes};
use axum::extract::Request;
use axum::response::Response;
use httpmock::MockServer;

use openstack_keystone::server::operator_approval::scope_covers;
use openstack_keystone_api_types::v4::operator_approval::ApprovalScope;

/// Base URL of the checking proxy. Panics on drop if a request was outside of
/// the scope.
pub(crate) struct ScopedServer {
    url: String,
    outside: Arc<Mutex<Vec<String>>>,
}

impl Deref for ScopedServer {
    type Target = str;

    fn deref(&self) -> &str {
        &self.url
    }
}

impl Drop for ScopedServer {
    fn drop(&mut self) {
        let outside = self.outside.lock().unwrap_or_else(PoisonError::into_inner);
        if !std::thread::panicking() {
            assert!(
                outside.is_empty(),
                "requests outside of the approval scope: {outside:?}"
            );
        }
    }
}

pub(crate) async fn scoped(server: &MockServer, scope: ApprovalScope) -> ScopedServer {
    let upstream = server.base_url();
    let outside = Arc::new(Mutex::new(Vec::new()));
    let recorded = Arc::clone(&outside);
    let app = Router::new().fallback(move |request: Request| {
        let upstream = upstream.clone();
        let recorded = Arc::clone(&recorded);
        async move { forward(&upstream, scope, &recorded, request).await }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    ScopedServer { url, outside }
}

async fn forward(
    upstream: &str,
    scope: ApprovalScope,
    outside: &Mutex<Vec<String>>,
    request: Request,
) -> Response {
    let (parts, body) = request.into_parts();
    let path = parts
        .uri
        .path_and_query()
        .map_or("/", |p| p.as_str())
        .to_string();
    if !scope_covers(scope, &parts.method, &path) {
        outside
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(format!("{} {path}", parts.method));
    }
    let mut headers = parts.headers;
    headers.remove("host");
    let response = crate::common::test_client()
        .request(parts.method, format!("{upstream}{path}"))
        .headers(headers)
        .body(to_bytes(body, usize::MAX).await.unwrap())
        .send()
        .await
        .unwrap();
    let mut forwarded = Response::builder().status(response.status());
    for (name, value) in response.headers() {
        if name != "transfer-encoding" && name != "connection" {
            forwarded = forwarded.header(name, value);
        }
    }
    forwarded
        .body(Body::from(response.bytes().await.unwrap()))
        .unwrap()
}
