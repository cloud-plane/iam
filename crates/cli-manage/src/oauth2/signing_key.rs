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
//! # OAuth2/OIDC signing-key management (ADR 0026 §3, ADR 0028).

use async_trait::async_trait;
use clap::{Parser, Subcommand};
use color_eyre::Report;

use openstack_keystone_config::LoadedConfig;

mod confirm_rotate;
mod ensure;
mod local_emergency;
mod rotate;

use crate::PerformAction;
use crate::oauth2::signing_key::confirm_rotate::ConfirmRotateCommand;
use crate::oauth2::signing_key::ensure::EnsureCommand;
use crate::oauth2::signing_key::local_emergency::LocalEmergencyCommand;
use crate::oauth2::signing_key::rotate::RotateCommand;

/// Manage the OAuth2/OIDC signing keys of a domain.
#[derive(Parser)]
pub(super) struct SigningKeyCommand {
    #[command(subcommand)]
    command: SigningKeyCommands,
}

#[async_trait]
impl PerformAction for SigningKeyCommand {
    async fn take_action(self, config: &LoadedConfig) -> Result<(), Report> {
        match self.command {
            SigningKeyCommands::ConfirmRotate(e) => e.take_action(config).await,
            SigningKeyCommands::Ensure(e) => e.take_action(config).await,
            SigningKeyCommands::LocalEmergency(e) => e.take_action(config).await,
            SigningKeyCommands::Rotate(e) => e.take_action(config).await,
        }
    }
}

#[derive(Subcommand)]
enum SigningKeyCommands {
    /// Confirm a pending emergency signing-key rotation (dual-control).
    ConfirmRotate(ConfirmRotateCommand),
    /// Idempotently ensure a domain has a signing key.
    Ensure(EnsureCommand),
    /// Node-local quorum-bypass emergency rotation candidates.
    LocalEmergency(LocalEmergencyCommand),
    /// Rotate a domain's signing key.
    Rotate(RotateCommand),
}
