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
//! Peer commands of the `storage` subcommand.

use async_trait::async_trait;
use clap::{Parser, Subcommand};
use color_eyre::Report;

use openstack_keystone_config::LoadedConfig;

mod demote;
mod list;
mod promote;
mod remove;

use crate::PerformAction;
use crate::storage::peer::demote::DemoteCommand;
use crate::storage::peer::list::ListCommand;
use crate::storage::peer::promote::PromoteCommand;
use crate::storage::peer::remove::RemoveCommand;

/// Manage the peers (voters and learners) of the Raft cluster.
#[derive(Parser)]
pub(super) struct PeerCommand {
    #[command(subcommand)]
    command: PeerCommands,
}

#[async_trait]
impl PerformAction for PeerCommand {
    async fn take_action(self, config: &LoadedConfig) -> Result<(), Report> {
        match self.command {
            PeerCommands::Demote(e) => e.take_action(config).await,
            PeerCommands::List(e) => e.take_action(config).await,
            PeerCommands::Promote(e) => e.take_action(config).await,
            PeerCommands::Remove(e) => e.take_action(config).await,
        }
    }
}

#[derive(Subcommand)]
enum PeerCommands {
    /// Demote a voter to a permanent non-voter.
    Demote(DemoteCommand),
    /// List the peers of the Raft cluster.
    List(ListCommand),
    /// Promote a learner to a voter.
    Promote(PromoteCommand),
    /// Remove a voter or a learner from the Raft cluster.
    Remove(RemoveCommand),
}
