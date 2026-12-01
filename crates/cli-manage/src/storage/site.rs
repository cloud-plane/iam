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
//! # Site registry of the `storage` subcommand.
//!
//! Sites are the recipients the DEK is wrapped for (`per_site` KEK provider).

use async_trait::async_trait;
use clap::{Parser, Subcommand};
use color_eyre::{Report, eyre::eyre};
use rustls::pki_types::{SubjectPublicKeyInfoDer, pem::PemObject};
use tonic::transport::Uri;

use openstack_keystone_config::LoadedConfig;
use openstack_keystone_distributed_storage::config::SiteSpec;
use openstack_keystone_distributed_storage::protobuf as pb;

mod add;
mod confirm;
mod list;
mod remove;

use crate::PerformAction;
use crate::storage::call_leader;
use crate::storage::site::add::AddCommand;
use crate::storage::site::confirm::ConfirmCommand;
use crate::storage::site::list::ListCommand;
use crate::storage::site::remove::RemoveCommand;

/// Manage the sites the DEK is wrapped for (`per_site` KEK provider).
///
/// `add` registers a site (or replaces the public key of one with the same
/// name; with `--remove` it also swaps out sites in one change) and `remove`
/// drops one; the new complete list is proposed on the
/// Raft leader. Every node then re-wraps the DEK envelopes it stores, so
/// register a site *before* starting and joining its node. The site of the
/// node answering cannot be removed.
///
/// Adding a site or replacing a site's key needs dual control: the command
/// stages the change and prints a `change_id`. A *different*
/// `storage-operator` must run `site confirm` within 5 minutes. Removals
/// apply at once but need `--allow-removal`.
///
/// After removing a site that must lose access, rotate the DEK with
/// `dek rotate`: the removed site still holds copies of older envelopes.
#[derive(Parser)]
pub(super) struct SiteCommand {
    #[command(subcommand)]
    command: SiteCommands,
}

#[async_trait]
impl PerformAction for SiteCommand {
    async fn take_action(self, config: &LoadedConfig) -> Result<(), Report> {
        match self.command {
            SiteCommands::Add(e) => e.take_action(config).await,
            SiteCommands::Confirm(e) => e.take_action(config).await,
            SiteCommands::List(e) => e.take_action(config).await,
            SiteCommands::Remove(e) => e.take_action(config).await,
        }
    }
}

#[derive(Subcommand)]
enum SiteCommands {
    /// Register a site or replace the key of a registered one.
    Add(AddCommand),
    /// Confirm a staged site-registry change (dual-control second factor).
    Confirm(ConfirmCommand),
    /// List the registered sites.
    List(ListCommand),
    /// Remove a site.
    Remove(RemoveCommand),
}

/// Applies `add` and `remove` to `current`, keeping the order of existing
/// sites and appending new ones.
fn apply_changes(
    mut current: Vec<pb::raft::Site>,
    add: Vec<pb::raft::Site>,
    remove: &[String],
) -> Result<Vec<pb::raft::Site>, Report> {
    for name in remove {
        let before = current.len();
        current.retain(|s| &s.name != name);
        if current.len() == before {
            return Err(eyre!("site '{name}' is not registered"));
        }
    }
    for site in add {
        match current.iter_mut().find(|s| s.name == site.name) {
            Some(existing) => *existing = site,
            None => current.push(site),
        }
    }
    Ok(current)
}

fn read_site(spec: &str) -> Result<pb::raft::Site, Report> {
    let parsed = SiteSpec::parse(spec)?;
    let pem = std::fs::read(parsed.file).map_err(|e| eyre!("reading {}: {e}", parsed.file))?;
    let der = SubjectPublicKeyInfoDer::from_pem_slice(&pem)
        .map_err(|e| eyre!("{} is not a PEM public key: {e}", parsed.file))?;
    Ok(pb::raft::Site {
        name: parsed.name.to_owned(),
        public_key_der: der.as_ref().to_vec(),
        key_version: parsed.key_version,
    })
}

/// The registered sites, as seen by the Raft leader.
async fn current_sites(
    config: &LoadedConfig,
    cluster_addr: Option<Uri>,
) -> Result<Vec<pb::raft::Site>, Report> {
    call_leader(config, cluster_addr, false, |mut client| async move {
        client.list_sites(()).await.map(|r| r.into_inner().sites)
    })
    .await
}

/// Proposes the registry that results from `add` and `remove` and reports
/// the outcome, including the dual-control hand-off when the change is staged.
async fn apply_site_change(
    config: &LoadedConfig,
    cluster_addr: Option<Uri>,
    add: &[String],
    remove: &[String],
    allow_removal: bool,
) -> Result<(), Report> {
    let current = current_sites(config, cluster_addr.clone()).await?;
    let add = add
        .iter()
        .map(|s| read_site(s))
        .collect::<Result<Vec<_>, _>>()?;
    let sites = apply_changes(current, add, remove)?;
    let names: Vec<_> = sites.iter().map(|s| s.name.clone()).collect();
    let resp = call_leader(config, cluster_addr.clone(), false, |mut client| {
        let request = pb::raft::SetSitesRequest {
            sites: sites.clone(),
            allow_site_removal: allow_removal,
        };
        async move {
            client
                .set_sites(request)
                .await
                .map(tonic::Response::into_inner)
        }
    })
    .await?;
    if resp.pending_site_change_id.is_empty() {
        println!("Sites are now: {}", names.join(", "));
    } else {
        let pending = call_leader(config, cluster_addr, false, |mut client| async move {
            client
                .get_pending_site_change(())
                .await
                .map(tonic::Response::into_inner)
        })
        .await?;
        println!(
            "Site change staged for: {}\nchange_id={}\ndigest={}",
            names.join(", "),
            resp.pending_site_change_id,
            resp.pending_site_change_digest,
        );
        for s in &pending.sites {
            println!(
                "  {}\tkey_version={}\tsha256={}",
                s.name, s.key_version, s.fingerprint
            );
        }
        println!(
            "\nGive the change_id and the digest to a second storage-operator over a \
             separate channel. They must confirm within 5 minutes:\n\
             \n  keystone-manage storage site confirm \\\n\
               \t--change-id {} --expect-digest {}",
            resp.pending_site_change_id, resp.pending_site_change_digest,
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(name: &str, v: u32) -> pb::raft::Site {
        pb::raft::Site {
            name: name.into(),
            public_key_der: vec![v as u8],
            key_version: v,
        }
    }

    #[test]
    fn test_apply_changes() {
        let out = apply_changes(
            vec![site("a", 1), site("b", 1)],
            vec![site("b", 2), site("c", 1)],
            &["a".to_string()],
        )
        .unwrap();
        let got: Vec<_> = out
            .iter()
            .map(|s| (s.name.as_str(), s.key_version))
            .collect();
        assert_eq!(got, vec![("b", 2), ("c", 1)]);
    }

    #[test]
    fn test_remove_unknown_site_fails() {
        assert!(apply_changes(vec![site("a", 1)], vec![], &["x".to_string()]).is_err());
    }

    #[test]
    fn test_add_can_remove_in_same_change() {
        use clap::Parser as _;
        assert!(
            add::AddCommand::try_parse_from([
                "add",
                "c=/c.pem",
                "--remove",
                "b",
                "--allow-removal"
            ])
            .is_ok()
        );
    }

    #[test]
    fn test_read_site_rejects_bad_input() {
        assert!(read_site("a").is_err());
        assert!(read_site("a=/nonexistent.pem").is_err());
    }
}
