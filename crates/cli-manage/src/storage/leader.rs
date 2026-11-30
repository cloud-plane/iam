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
//! Leader commands of the `storage` subcommand.

use async_trait::async_trait;
use clap::{Parser, Subcommand};
use color_eyre::Report;

use openstack_keystone_config::LoadedConfig;

mod transfer;

use crate::PerformAction;
use crate::storage::leader::transfer::TransferCommand;

/// Manage Raft leadership.
#[derive(Parser)]
pub(super) struct LeaderCommand {
    #[command(subcommand)]
    command: LeaderCommands,
}

#[async_trait]
impl PerformAction for LeaderCommand {
    async fn take_action(self, config: &LoadedConfig) -> Result<(), Report> {
        match self.command {
            LeaderCommands::Transfer(e) => e.take_action(config).await,
        }
    }
}

#[derive(Subcommand)]
enum LeaderCommands {
    /// Hand Raft leadership over to another voter.
    Transfer(TransferCommand),
}
