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
//! Node commands of the `storage` subcommand.

use async_trait::async_trait;
use clap::{Parser, Subcommand};
use color_eyre::Report;

use openstack_keystone_config::LoadedConfig;

mod join;
mod metrics;
mod status;

use crate::PerformAction;
use crate::storage::node::join::JoinCommand;
use crate::storage::node::metrics::MetricsCommand;
use crate::storage::node::status::StatusCommand;

/// Join this host's node to a cluster and inspect nodes.
#[derive(Parser)]
pub(super) struct NodeCommand {
    #[command(subcommand)]
    command: NodeCommands,
}

#[async_trait]
impl PerformAction for NodeCommand {
    async fn take_action(self, config: &LoadedConfig) -> Result<(), Report> {
        match self.command {
            NodeCommands::Join(e) => e.take_action(config).await,
            NodeCommands::Metrics(e) => e.take_action(config).await,
            NodeCommands::Status(e) => e.take_action(config).await,
        }
    }
}

#[derive(Subcommand)]
enum NodeCommands {
    /// Join this host's node to the Raft cluster as a learner.
    Join(JoinCommand),
    /// Show raw cluster metrics from a Raft node.
    Metrics(MetricsCommand),
    /// Show a node's Raft role and storage-encryption state.
    Status(StatusCommand),
}
