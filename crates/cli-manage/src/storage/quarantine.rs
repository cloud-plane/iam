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
//! Quarantine commands of the `storage` subcommand.

use async_trait::async_trait;
use clap::{Parser, Subcommand};
use color_eyre::Report;

use openstack_keystone_config::LoadedConfig;

mod clear;

use crate::PerformAction;
use crate::storage::quarantine::clear::ClearCommand;

/// Manage quarantined keyspace partitions.
#[derive(Parser)]
pub(super) struct QuarantineCommand {
    #[command(subcommand)]
    command: QuarantineCommands,
}

#[async_trait]
impl PerformAction for QuarantineCommand {
    async fn take_action(self, config: &LoadedConfig) -> Result<(), Report> {
        match self.command {
            QuarantineCommands::Clear(e) => e.take_action(config).await,
        }
    }
}

#[derive(Subcommand)]
enum QuarantineCommands {
    /// Clear a quarantined keyspace partition.
    Clear(ClearCommand),
}
