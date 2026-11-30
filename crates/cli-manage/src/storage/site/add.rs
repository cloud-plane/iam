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

/// Register a site or replace the public key of a registered one.
///
/// The change is staged and needs confirmation by a different
/// `storage-operator` (`site confirm`) within 5 minutes. `--remove` drops
/// sites in the same proposal, so a site can be swapped for another in one
/// step (needs `--allow-removal`).
#[derive(Parser)]
pub(super) struct AddCommand {
    /// Site to add or update, as `<name>=<public_key_pem_file>[@<version>]`
    /// (SubjectPublicKeyInfo PEM, RSA of at least 2048 bits). Repeatable.
    #[arg(required = true)]
    sites: Vec<String>,
    /// Name of a site to remove in the same change. Repeatable.
    #[arg(long = "remove")]
    remove: Vec<String>,
    /// Confirm that the new list may drop registered sites.
    #[arg(long)]
    allow_removal: bool,
    /// Cluster member to contact first (e.g. `https://127.0.0.1:50051`).
    /// Defaults to this host's `node_cluster_addr`.
    #[arg(long)]
    cluster_addr: Option<Uri>,
}

#[async_trait]
impl PerformAction for AddCommand {
    async fn take_action(self, config: &LoadedConfig) -> Result<(), Report> {
        if !self.remove.is_empty() && !self.allow_removal {
            return Err(eyre!("site add --remove needs --allow-removal"));
        }
        apply_site_change(
            config,
            self.cluster_addr,
            &self.sites,
            &self.remove,
            self.allow_removal,
        )
        .await
    }
}
