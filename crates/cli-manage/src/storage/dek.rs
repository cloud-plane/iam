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
//! Data Encryption Key commands of the `storage` subcommand.

use async_trait::async_trait;
use clap::{Parser, Subcommand};
use color_eyre::Report;

use openstack_keystone_config::LoadedConfig;

mod confirm_rotate;
mod local_emergency;
mod rotate;

use crate::PerformAction;
use crate::storage::dek::confirm_rotate::ConfirmRotateCommand;
use crate::storage::dek::local_emergency::LocalEmergencyCommand;
use crate::storage::dek::rotate::RotateCommand;

/// Manage the Data Encryption Key (DEK).
#[derive(Parser)]
pub(super) struct DekCommand {
    #[command(subcommand)]
    command: DekCommands,
}

#[async_trait]
impl PerformAction for DekCommand {
    async fn take_action(self, config: &LoadedConfig) -> Result<(), Report> {
        match self.command {
            DekCommands::ConfirmRotate(e) => e.take_action(config).await,
            DekCommands::LocalEmergency(e) => e.take_action(config).await,
            DekCommands::Rotate(e) => e.take_action(config).await,
        }
    }
}

#[derive(Subcommand)]
enum DekCommands {
    /// Confirm a pending emergency DEK rotation (dual-control).
    ConfirmRotate(ConfirmRotateCommand),
    /// Node-local quorum-bypass emergency DEK rotations.
    LocalEmergency(LocalEmergencyCommand),
    /// Rotate the Data Encryption Key (DEK).
    Rotate(RotateCommand),
}
