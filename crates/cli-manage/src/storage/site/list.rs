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
use color_eyre::Report;
use tonic::transport::Uri;

use openstack_keystone_config::LoadedConfig;
use openstack_keystone_distributed_storage::protobuf as pb;

use crate::PerformAction;
use crate::common::{TableRow, print_list};
use crate::storage::site::current_sites;

/// List the registered sites.
#[derive(Parser)]
pub(super) struct ListCommand {
    /// Cluster member to contact first (e.g. `https://127.0.0.1:50051`).
    /// Defaults to this host's `node_cluster_addr`.
    #[arg(long)]
    cluster_addr: Option<Uri>,
}

#[async_trait]
impl PerformAction for ListCommand {
    async fn take_action(self, config: &LoadedConfig) -> Result<(), Report> {
        let sites = current_sites(config, self.cluster_addr).await?;
        print_list(&sites);
        Ok(())
    }
}

impl TableRow for pb::raft::Site {
    fn headers() -> &'static [&'static str] {
        &["Name", "Key version"]
    }

    fn row(&self) -> Vec<String> {
        vec![self.name.clone(), self.key_version.to_string()]
    }
}
