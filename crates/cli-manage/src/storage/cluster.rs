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
//! Cluster lifecycle commands of the `storage` subcommand.

use async_trait::async_trait;
use clap::{Parser, Subcommand};
use color_eyre::Report;

use openstack_keystone_config::LoadedConfig;

mod backup;
mod init;
mod restore;

use crate::PerformAction;
use crate::storage::cluster::backup::BackupCommand;
use crate::storage::cluster::init::InitCommand;
use crate::storage::cluster::restore::RestoreCommand;

/// Initialize, back up and restore the storage cluster.
#[derive(Parser)]
pub(super) struct ClusterCommand {
    #[command(subcommand)]
    command: ClusterCommands,
}

#[async_trait]
impl PerformAction for ClusterCommand {
    async fn take_action(self, config: &LoadedConfig) -> Result<(), Report> {
        match self.command {
            ClusterCommands::Backup(e) => e.take_action(config).await,
            ClusterCommands::Init(e) => e.take_action(config).await,
            ClusterCommands::Restore(e) => e.take_action(config).await,
        }
    }
}

#[derive(Subcommand)]
enum ClusterCommands {
    /// Create an encrypted operator backup.
    Backup(BackupCommand),
    /// Initialize a new storage cluster.
    Init(InitCommand),
    /// Restore an encrypted operator backup.
    Restore(RestoreCommand),
}
