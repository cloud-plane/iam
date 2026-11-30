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
//! # OAuth2 session triage and revocation (ADR 0026 §9).

use async_trait::async_trait;
use clap::{Parser, Subcommand};
use color_eyre::Report;

use openstack_keystone_api_types::v4::oauth2_revocation::Oauth2Session;
use openstack_keystone_config::LoadedConfig;

mod list;
mod revoke;

use crate::PerformAction;
use crate::common::TableRow;
use crate::oauth2::session::list::ListCommand;
use crate::oauth2::session::revoke::RevokeCommand;

impl TableRow for Oauth2Session {
    fn headers() -> &'static [&'static str] {
        &[
            "Family ID",
            "Client",
            "Issued At",
            "Last Rotated",
            "Revoked At",
            "Reason",
        ]
    }

    fn row(&self) -> Vec<String> {
        vec![
            self.family_id.clone(),
            self.client_id.clone(),
            self.issued_at.to_string(),
            self.last_rotated.to_string(),
            self.revoked_at
                .map(|t| t.to_string())
                .unwrap_or_else(|| "-".into()),
            self.revocation_reason.clone().unwrap_or_else(|| "-".into()),
        ]
    }
}

/// Inspect and revoke OAuth2 sessions (refresh token families).
#[derive(Parser)]
pub(super) struct SessionCommand {
    #[command(subcommand)]
    command: SessionCommands,
}

#[derive(Subcommand)]
enum SessionCommands {
    /// List the sessions (refresh token families) of a user.
    List(ListCommand),
    /// Revoke the sessions of a user, a client or a whole domain.
    Revoke(RevokeCommand),
}

#[async_trait]
impl PerformAction for SessionCommand {
    async fn take_action(self, config: &LoadedConfig) -> Result<(), Report> {
        match self.command {
            SessionCommands::List(c) => c.take_action(config).await,
            SessionCommands::Revoke(c) => c.take_action(config).await,
        }
    }
}
