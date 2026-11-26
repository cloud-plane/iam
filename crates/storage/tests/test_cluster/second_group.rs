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
//! A second Raft group in the same process (ADR 0045 section 4,
//! reservation group): own listener, database and audit spool, nothing
//! shared with the primary group. Both groups use the same dev KEK here;
//! only a production KEK provider gives each group its own.

use openstack_keystone_config::{Config, ConfigManager, LoadedConfig};
use openstack_keystone_distributed_storage::app::init_reservation_storage;
use openstack_keystone_distributed_storage::config::ReservationStorageConfiguration;
use oslo_config::SectionBag;

use super::harness::*;
use super::*;

const SECOND_GROUP_PORT_BASE: u16 = 3000;

#[serial_test::serial]
#[test]
fn test_two_groups_keep_separate_data() {
    TypeConfig::run(test_two_groups_inner()).unwrap();
}

#[allow(unsafe_code)]
async fn test_two_groups_inner() -> Result<()> {
    let provider = openstack_keystone_tls_provider::provider();
    let _ = rustls::crypto::CryptoProvider::install_default(provider);
    let tls = common::make_certificates()?;

    // Primary group: node 1.
    let (primary, mut primary_admin) =
        start_single_node_cluster(SECOND_GROUP_PORT_BASE, &tls).await?;

    // Reservation group: its own node 1 on another port and database.
    let group_dir = TempDir::new()?;
    let group_config = get_ds_config_with_port(
        1,
        SECOND_GROUP_PORT_BASE + 10,
        group_dir.path().into(),
        tls.clone(),
    );
    let mut sections = SectionBag::default();
    sections.insert(ReservationStorageConfiguration(group_config.clone()));
    let manager: Arc<ConfigManager> =
        ConfigManager::not_watched_loaded(LoadedConfig::with_sections(Config::default(), sections));
    // SAFETY: nodes are initialised sequentially, see `InstanceHolder`.
    unsafe {
        std::env::set_var("KEYSTONE_DEV_KEK", TEST_KEK_HEX);
        std::env::set_var("KEYSTONE_ALLOW_ENV_KEK", "1");
    }
    let group = init_reservation_storage(&manager).await?;
    let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel::<()>();
    let server = {
        let (config, storage) = (group_config.clone(), group.clone());
        thread::spawn(move || {
            let mut rt = AsyncRuntimeOf::<TypeConfig>::new(1);
            rt.block_on(async {
                tokio::select! {
                    _ = start_raft_app(&config, &storage) => {},
                    _ = shutdown_rx => {},
                }
            });
        })
    };
    wait_for_listener(group_config.node_listener_addr).await;
    let mut group_admin = new_admin_client(
        group_config.node_cluster_addr.clone(),
        &get_client_tls_config(&group_config)?,
    )
    .await?;
    group_admin
        .init(pb::raft::InitRequest {
            nodes: vec![new_node_with_port(1, SECOND_GROUP_PORT_BASE + 10)],
        })
        .await?;
    wait_for_leader(&mut group_admin, 1).await;
    // The primary stays led.
    wait_for_leader(&mut primary_admin, 1).await;

    // The same key holds a different value in each group.
    set_value_retrying(&primary.storage, "k", "primary").await?;
    set_value_retrying(&group, "k", "reservation").await?;
    let p = get_by_key_retrying(&primary.storage, b"k", None)
        .await?
        .ok_or_else(|| eyre::eyre!("primary lost its write"))?;
    let g = get_by_key_retrying(&group, b"k", None)
        .await?
        .ok_or_else(|| eyre::eyre!("group lost its write"))?;
    assert_eq!("primary", p.try_deserialize::<String>()?.data);
    assert_eq!("reservation", g.try_deserialize::<String>()?.data);

    // Own database, listener and audit spool; not the primary's.
    assert_ne!(group_config.path, primary.config.path);
    assert_ne!(
        group_config.node_listener_addr,
        primary.config.node_listener_addr
    );
    assert!(group_config.path.join("audit-spool").is_dir());
    assert!(
        !primary
            .config
            .path
            .join("audit-spool")
            .starts_with(&group_config.path)
    );

    // Release the Fjall locks and the listeners before the temp dirs go.
    group.raft.shutdown().await.ok();
    primary.storage.raft.shutdown().await.ok();
    let _ = shutdown_tx.send(());
    server.join().ok();
    Ok(())
}
