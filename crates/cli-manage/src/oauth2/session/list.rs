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

use async_trait::async_trait;
use clap::Parser;
use color_eyre::{Report, eyre::WrapErr};
use reqwest::Client;

use openstack_keystone_api_types::v4::oauth2_revocation::Oauth2SessionList;
use openstack_keystone_api_types::v4::operator_approval::ApprovalScope;
use openstack_keystone_config::LoadedConfig;

use crate::PerformAction;
use crate::common::{
    ADMIN_BASE_URL, Intent, OutputFormat, build_admin_client, print_json, print_list,
};
use crate::oauth2::{domain_url, ensure_success};

/// List the sessions of a user.
#[derive(Parser)]
pub(super) struct ListCommand {
    /// Domain of the user.
    #[arg(long)]
    domain: String,
    /// User whose sessions are listed.
    #[arg(long)]
    user: String,
    /// Output format.
    #[arg(long, value_enum, default_value_t = OutputFormat::Text)]
    format: OutputFormat,
}

impl ListCommand {
    /// Fetch the sessions of the user through a pre-built admin client.
    pub(super) async fn list_with_client(
        &self,
        client: &Client,
        base_url: &str,
    ) -> Result<Oauth2SessionList, Report> {
        let res = client
            .get(domain_url(base_url, &self.domain, &["sessions"]))
            .query(&[("user_id", &self.user)])
            .send()
            .await
            .wrap_err("sessions request failed")?;
        let res = ensure_success(res, "listing sessions").await?;
        Ok(res.json().await?)
    }
}

#[async_trait]
impl PerformAction for ListCommand {
    async fn take_action(self, config: &LoadedConfig) -> Result<(), Report> {
        let client = build_admin_client(config, Intent::Session(ApprovalScope::Oauth2)).await?;
        let body = self.list_with_client(&client, ADMIN_BASE_URL).await?;
        match self.format {
            OutputFormat::Json => print_json(&body)?,
            OutputFormat::Text => {
                let truncated = body.truncated;
                print_list(&body.oauth2_sessions);
                if truncated {
                    println!(
                        "warning: listing is truncated, the user has more sessions than shown; \
                         sessions beyond the listing limit were not returned"
                    );
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use httpmock::{Method, MockServer};

    use super::*;
    use crate::common::TableRow;
    use crate::common::scoped::scoped;
    use openstack_keystone_api_types::v4::oauth2_revocation::Oauth2Session;

    #[test]
    fn test_parses_list() {
        let c = ListCommand::parse_from(["list", "--domain", "d", "--user", "u"]);
        assert_eq!(c.user, "u");
        assert!(ListCommand::try_parse_from(["list", "--domain", "d"]).is_err());
    }

    #[test]
    fn test_truncated_flag_defaults_to_false() {
        let list: Oauth2SessionList = serde_json::from_str(r#"{"oauth2_sessions": []}"#).unwrap();
        assert!(!list.truncated);
        let list: Oauth2SessionList =
            serde_json::from_str(r#"{"oauth2_sessions": [], "truncated": true}"#).unwrap();
        assert!(list.truncated);
    }

    #[test]
    fn test_session_rows() {
        let rows: Vec<Vec<String>> = [
            Oauth2Session {
                client_id: "c1".into(),
                family_id: "f1".into(),
                issued_at: 10,
                last_rotated: 20,
                revocation_reason: None,
                revoked_at: None,
                user_id: "u".into(),
            },
            Oauth2Session {
                client_id: "c2".into(),
                family_id: "f2".into(),
                issued_at: 30,
                last_rotated: 40,
                revocation_reason: Some("user_logout".into()),
                revoked_at: Some(50),
                user_id: "u".into(),
            },
        ]
        .iter()
        .map(TableRow::row)
        .collect();
        let expected: Vec<Vec<String>> = vec![
            ["f1", "c1", "10", "20", "-", "-"]
                .map(String::from)
                .to_vec(),
            ["f2", "c2", "30", "40", "50", "user_logout"]
                .map(String::from)
                .to_vec(),
        ];
        assert_eq!(rows, expected);
    }

    #[tokio::test]
    async fn test_list_queries_user_sessions() {
        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(Method::GET)
                .path("/v4/oauth2/domain-1/sessions")
                .query_param("user_id", "user-1");
            then.status(200)
                .header("content-type", "application/json")
                .json_body_obj(&serde_json::json!({
                    "oauth2_sessions": [{
                        "client_id": "c1",
                        "family_id": "f1",
                        "user_id": "user-1",
                        "issued_at": 10,
                        "last_rotated": 20
                    }]
                }));
        });

        let cmd = ListCommand {
            domain: "domain-1".into(),
            user: "user-1".into(),
            format: OutputFormat::Text,
        };
        let body = cmd
            .list_with_client(
                &crate::common::test_client(),
                &scoped(&server, ApprovalScope::Oauth2).await,
            )
            .await
            .unwrap();
        assert_eq!(body.oauth2_sessions.len(), 1);
        assert_eq!(body.oauth2_sessions[0].family_id, "f1");
    }

    #[tokio::test]
    async fn test_list_reports_server_error() {
        let server = MockServer::start();
        server.mock(|when, then| {
            when.method(Method::GET)
                .path("/v4/oauth2/domain-1/sessions");
            then.status(404).body("no such domain");
        });

        let cmd = ListCommand {
            domain: "domain-1".into(),
            user: "user-1".into(),
            format: OutputFormat::Text,
        };
        let err = cmd
            .list_with_client(
                &crate::common::test_client(),
                &scoped(&server, ApprovalScope::Oauth2).await,
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("listing sessions failed"));
        assert!(err.to_string().contains("no such domain"));
    }
}
