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
//! # Node-local emergency signing-key rotation candidates (ADR 0028 §6).

use async_trait::async_trait;
use clap::{Parser, Subcommand};
use color_eyre::Report;

use openstack_keystone_config::LoadedConfig;

mod list;
mod reconcile;

use crate::PerformAction;
use crate::oauth2::signing_key::local_emergency::list::ListCommand;
use crate::oauth2::signing_key::local_emergency::reconcile::ReconcileCommand;

/// Manage node-local, quorum-bypass emergency signing-key rotation
/// candidates.
#[derive(Parser)]
pub(super) struct LocalEmergencyCommand {
    #[command(subcommand)]
    command: LocalEmergencyCommands,
}

#[async_trait]
impl PerformAction for LocalEmergencyCommand {
    async fn take_action(self, config: &LoadedConfig) -> Result<(), Report> {
        match self.command {
            LocalEmergencyCommands::List(e) => e.take_action(config).await,
            LocalEmergencyCommands::Reconcile(e) => e.take_action(config).await,
        }
    }
}

#[derive(Subcommand)]
enum LocalEmergencyCommands {
    /// List node-local emergency rotation candidates.
    List(ListCommand),
    /// Reconcile a node-local emergency rotation candidate.
    Reconcile(ReconcileCommand),
}
