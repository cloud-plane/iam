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
//! # OAuth2 subcommand of the keystone-manage cli.
//!
//! Every subcommand talks to the admin API over the admin Unix socket via
//! [`build_admin_client`]. Each one splits its work into a `*_with_client`
//! method that takes the HTTP client and base URL, so it can be unit tested
//! against a mock server, and a `take_action` that wires in the real admin
//! client.

use async_trait::async_trait;
use clap::{Parser, Subcommand};
use color_eyre::{Report, eyre::eyre};
use percent_encoding::{AsciiSet, CONTROLS, utf8_percent_encode};
use reqwest::Response;

use openstack_keystone_config::LoadedConfig;

mod client;
mod session;
mod signing_key;

use crate::PerformAction;
use crate::oauth2::client::ClientCommand;
use crate::oauth2::session::SessionCommand;
use crate::oauth2::signing_key::SigningKeyCommand;

/// OAuth2/OIDC provider administration (ADR 0026).
#[derive(Parser)]
pub struct Oauth2Command {
    #[command(subcommand)]
    command: Oauth2Commands,
}

#[async_trait]
impl PerformAction for Oauth2Command {
    async fn take_action(self, config: &LoadedConfig) -> Result<(), Report> {
        match self.command {
            Oauth2Commands::Client(e) => e.take_action(config).await,
            Oauth2Commands::Session(e) => e.take_action(config).await,
            Oauth2Commands::SigningKey(e) => e.take_action(config).await,
        }
    }
}

#[derive(Subcommand)]
enum Oauth2Commands {
    /// Clients (relying parties and machine identities).
    Client(ClientCommand),
    /// Sessions (refresh token families).
    Session(SessionCommand),
    /// Domain signing keys.
    SigningKey(SigningKeyCommand),
}

/// Characters escaped inside one URL path segment.
const PATH_SEGMENT: &AsciiSet = &CONTROLS
    .add(b' ')
    .add(b'"')
    .add(b'#')
    .add(b'%')
    .add(b'/')
    .add(b'<')
    .add(b'>')
    .add(b'?')
    .add(b'`')
    .add(b'{')
    .add(b'}')
    .add(b'\\');

/// Build `{base_url}/v4/oauth2/{domain}/{segments...}`, percent-encoding every
/// path segment so that operator input cannot alter the request path or
/// query.
fn domain_url(base_url: &str, domain: &str, segments: &[&str]) -> String {
    let mut url = format!(
        "{base_url}/v4/oauth2/{}",
        utf8_percent_encode(domain, PATH_SEGMENT)
    );
    for segment in segments {
        url.push('/');
        url.extend(utf8_percent_encode(segment, PATH_SEGMENT));
    }
    url
}

/// Turn a non-2xx admin API response into an error that carries the status
/// and the response body. `action` names the operation in the message.
async fn ensure_success(res: Response, action: &str) -> Result<Response, Report> {
    let status = res.status();
    if status.is_success() {
        return Ok(res);
    }
    let body = res
        .text()
        .await
        .unwrap_or_else(|e| format!("<unreadable response body: {e}>"));
    Err(eyre!("{action} failed: {status} ({body})"))
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use openstack_keystone_config::Config;

    use super::*;
    use crate::common::{Intent, build_admin_client};
    use openstack_keystone_api_types::v4::operator_approval::ApprovalScope;

    #[test]
    fn test_parses_signing_key_rotate_subcommand() {
        let cmd = Oauth2Command::try_parse_from([
            "oauth2",
            "signing-key",
            "rotate",
            "--domain",
            "domain-1",
        ])
        .unwrap();
        assert!(matches!(cmd.command, Oauth2Commands::SigningKey(_)));
    }

    #[test]
    fn test_parses_signing_key_confirm_rotate_subcommand() {
        assert!(
            Oauth2Command::try_parse_from([
                "oauth2",
                "signing-key",
                "confirm-rotate",
                "--domain",
                "domain-1",
                "--rotation-id",
                "rot-1",
            ])
            .is_ok()
        );
    }

    #[test]
    fn test_parses_signing_key_local_emergency_subcommands() {
        for args in [
            vec![
                "oauth2",
                "signing-key",
                "local-emergency",
                "list",
                "--domain",
                "d",
            ],
            vec![
                "oauth2",
                "signing-key",
                "local-emergency",
                "reconcile",
                "--domain",
                "d",
                "--rotation-id",
                "r",
            ],
        ] {
            assert!(Oauth2Command::try_parse_from(args).is_ok());
        }
    }

    #[test]
    fn test_parses_session_subcommands() {
        assert!(
            Oauth2Command::try_parse_from([
                "oauth2", "session", "list", "--domain", "d", "--user", "u"
            ])
            .is_ok()
        );
        assert!(
            Oauth2Command::try_parse_from([
                "oauth2", "session", "revoke", "--domain", "d", "--all"
            ])
            .is_ok()
        );
    }

    #[test]
    fn test_domain_url_encodes_segments() {
        assert_eq!(
            domain_url("https://localhost", "d1", &[]),
            "https://localhost/v4/oauth2/d1"
        );
        assert_eq!(
            domain_url("https://localhost", "d/1?x", &["clients", "p#1"]),
            "https://localhost/v4/oauth2/d%2F1%3Fx/clients/p%231"
        );
        assert_eq!(
            domain_url("https://localhost", "d", &["../x"]),
            "https://localhost/v4/oauth2/d/..%2Fx"
        );
    }

    #[tokio::test]
    async fn test_admin_client_requires_admin_interface() {
        let err = build_admin_client(&Config::default(), Intent::Session(ApprovalScope::Oauth2))
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("admin interface not configured"),
            "unexpected error: {err}"
        );
    }
}
