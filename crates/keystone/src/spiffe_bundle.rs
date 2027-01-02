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
// Crypto inventory: TOK-4 (TLS verification of the bundle endpoint by
// `reqwest`).
//! # SPIRE trust-bundle fetching (ADR 0036 §5.1)
//!
//! Re-exports the bundle cache of the core crate and adds the fetcher that
//! reads a bundle endpoint over HTTPS. The URL always comes from
//! `[oauth2] jwt_svid_bundles`, never from a request, so a client cannot steer
//! the fetch.

use std::time::Duration;

use async_trait::async_trait;

use openstack_keystone_config::JwtSvidBundleSource;
pub use openstack_keystone_core::spiffe_bundle::*;

/// Time allowed for one bundle fetch, connection included.
const FETCH_TIMEOUT: Duration = Duration::from_secs(10);

/// Fetches bundles from files and `https://` URLs.
///
/// TLS verification is on and redirects are not followed: a bundle endpoint
/// that moves must be reconfigured, not trusted to point elsewhere. The body is
/// read up to [`MAX_BUNDLE_BYTES`] and not further.
pub struct ConfiguredBundleFetcher {
    client: reqwest::Client,
    files: FileBundleFetcher,
}

impl ConfiguredBundleFetcher {
    /// Build the fetcher.
    ///
    /// # Errors
    /// The HTTP client could not be built.
    pub fn new() -> Result<Self, reqwest::Error> {
        Self::build(true)
    }

    fn build(https_only: bool) -> Result<Self, reqwest::Error> {
        openstack_keystone_tls_provider::install_default();
        let client = reqwest::Client::builder()
            .https_only(https_only)
            .redirect(reqwest::redirect::Policy::none())
            .timeout(FETCH_TIMEOUT)
            .build()?;
        Ok(Self {
            client,
            files: FileBundleFetcher,
        })
    }
}

#[async_trait]
impl BundleFetcher for ConfiguredBundleFetcher {
    async fn fetch(&self, source: &JwtSvidBundleSource) -> Result<Vec<u8>, String> {
        let JwtSvidBundleSource::Url(url) = source else {
            return self.files.fetch(source).await;
        };
        let mut response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|e| e.without_url().to_string())?;
        // Not `error_for_status`: an unfollowed redirect (3xx) is a refusal
        // too, not an empty bundle.
        if !response.status().is_success() {
            return Err(format!(
                "the bundle endpoint answered {}",
                response.status()
            ));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|e| e.without_url().to_string())?
        {
            body.extend_from_slice(&chunk);
            if body.len() > MAX_BUNDLE_BYTES {
                return Err("the bundle response is too large".into());
            }
        }
        Ok(body)
    }
}

#[cfg(test)]
mod tests {
    use httpmock::prelude::*;

    use super::*;

    fn plain_http_fetcher() -> ConfiguredBundleFetcher {
        ConfiguredBundleFetcher::build(false).unwrap()
    }

    #[tokio::test]
    async fn fetches_a_bundle_body() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|when, then| {
                when.method(GET).path("/bundle");
                then.status(200).body(r#"{"keys":[]}"#);
            })
            .await;
        let src = JwtSvidBundleSource::Url(server.url("/bundle"));
        let body = plain_http_fetcher().fetch(&src).await.unwrap();
        assert_eq!(body, br#"{"keys":[]}"#);
    }

    #[tokio::test]
    async fn refuses_errors_redirects_and_oversized_bodies() {
        let server = MockServer::start_async().await;
        server
            .mock_async(|when, then| {
                when.path("/down");
                then.status(503);
            })
            .await;
        server
            .mock_async(|when, then| {
                when.path("/moved");
                then.status(302).header("location", "http://evil.example/");
            })
            .await;
        server
            .mock_async(|when, then| {
                when.path("/big");
                then.status(200).body(vec![b' '; MAX_BUNDLE_BYTES + 1]);
            })
            .await;
        let fetcher = plain_http_fetcher();
        for path in ["/down", "/moved", "/big"] {
            let src = JwtSvidBundleSource::Url(server.url(path));
            assert!(fetcher.fetch(&src).await.is_err(), "{path}");
        }
    }

    #[tokio::test]
    async fn plain_http_is_refused_by_default() {
        let server = MockServer::start_async().await;
        let src = JwtSvidBundleSource::Url(server.url("/bundle"));
        let fetcher = ConfiguredBundleFetcher::new().unwrap();
        assert!(fetcher.fetch(&src).await.is_err());
    }
}
