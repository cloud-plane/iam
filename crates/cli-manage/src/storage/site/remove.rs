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
use color_eyre::{Report, eyre::eyre};
use tonic::transport::Uri;

use openstack_keystone_config::LoadedConfig;

use crate::PerformAction;
use crate::storage::site::apply_site_change;

/// Remove sites from the registry.
///
/// Applies at once but needs `--allow-removal`. Rotate the DEK afterwards
/// (`dek rotate`): the removed site still holds copies of older envelopes.
#[derive(Parser)]
pub(super) struct RemoveCommand {
    /// Name of the site to remove. Repeatable.
    #[arg(required = true)]
    names: Vec<String>,
    /// Cluster member to contact first (e.g. `https://127.0.0.1:50051`).
    /// Defaults to this host's `node_cluster_addr`.
    #[arg(long)]
    cluster_addr: Option<Uri>,
    /// Confirm that the new list may drop registered sites.
    #[arg(long)]
    allow_removal: bool,
}

#[async_trait]
impl PerformAction for RemoveCommand {
    async fn take_action(self, config: &LoadedConfig) -> Result<(), Report> {
        if !self.allow_removal {
            return Err(eyre!("site remove needs --allow-removal"));
        }
        apply_site_change(config, self.cluster_addr, &[], &self.names, true).await
    }
}
