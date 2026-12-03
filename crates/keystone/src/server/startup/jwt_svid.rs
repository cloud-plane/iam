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
//! JWT-SVID client authentication start-up (ADR 0036 §5.1, ADR 0044 §4).
//!
//! Builds the trust-bundle cache and the assertion replay store from
//! `[oauth2]` and installs the runtime into the service state. Does nothing
//! unless `[oauth2] jwt_svid_audience` is set.

use std::sync::Arc;
use std::time::Duration;

use color_eyre::eyre::{Result, eyre};
use tokio::time::MissedTickBehavior;
use tokio_util::sync::CancellationToken;
use tracing::{info, warn};

use openstack_keystone_config::AssertionReplayStore;
use openstack_keystone_core::keystone::ServiceState;
use openstack_keystone_core::oauth2_client::assertion_replay::{
    ASSERTION_MAX_LIFETIME_SECS, AssertionReplayCache, AssertionReplayLimits,
};
use openstack_keystone_core::oauth2_client::jwt_svid_auth::JwtSvidRuntime;
use openstack_keystone_single_use_driver_raft::{RaftSingleUseConfig, RaftSingleUseStore, UseCase};

use crate::spiffe_bundle::{BundleCacheConfig, ConfiguredBundleFetcher, SpiffeBundleCache};

/// Period of the replay store maintenance (local purge, leader-only Raft
/// bucket drop).
const CLEANUP_PERIOD: Duration = Duration::from_secs(60);

/// Install the JWT-SVID runtime when it is configured.
///
/// # Errors
/// An invalid combination of `[oauth2]` settings (an explicit `raft` replay
/// store without Raft storage, a `local` one without the per-node
/// acknowledgement), an unknown algorithm name, or an HTTP client that cannot
/// be built. Start-up fails: JWT-SVID authentication never runs without its
/// replay check.
pub async fn install(state: &ServiceState, token: &CancellationToken) -> Result<()> {
    let config = state.config_manager.config.read().await.oauth2.clone();
    if config.jwt_svid_audience.is_none() {
        return Ok(());
    }
    let raft = state.storage.clone();
    let store = config
        .resolve_assertion_replay_store(raft.is_some())
        .map_err(|e| eyre!(e))?;

    let bundles = SpiffeBundleCache::new(
        &config.jwt_svid_bundle_sources().map_err(|e| eyre!(e))?,
        Arc::new(ConfiguredBundleFetcher::new()?),
        BundleCacheConfig {
            refresh_interval: Duration::from_secs(u64::from(
                config.jwt_svid_bundle_refresh_seconds,
            )),
            max_staleness: Duration::from_secs(u64::from(
                config.jwt_svid_bundle_max_staleness_seconds,
            )),
        },
    );
    let replay = match (store, raft) {
        (AssertionReplayStore::Raft, Some(storage)) => {
            AssertionReplayCache::new(Arc::new(RaftSingleUseStore::new(
                storage,
                UseCase::Assertion,
                RaftSingleUseConfig::for_assertions(ASSERTION_MAX_LIFETIME_SECS),
            )))
        }
        (AssertionReplayStore::Raft, None) => {
            // `resolve_assertion_replay_store` already refused this.
            return Err(eyre!("assertion_replay_store = raft needs Raft storage"));
        }
        (AssertionReplayStore::Local, _) => {
            warn!(
                "JWT-SVID client assertions use the per-node replay store: an assertion can \
                 be replayed once on every node (allow_per_node_assertion_replay is set)"
            );
            AssertionReplayCache::local(AssertionReplayLimits {
                max_per_issuer: config.assertion_replay_cache_max_entries_per_issuer as usize,
                max_per_domain: config.assertion_replay_cache_max_entries_per_domain as usize,
                max_total: config.assertion_replay_cache_max_entries as usize,
            })
        }
    };

    let runtime = JwtSvidRuntime::from_config(&config, bundles, replay)
        .map_err(|e| eyre!("[oauth2] jwt_svid_algorithms: {e}"))?
        .map(Arc::new);
    let Some(runtime) = runtime else {
        return Ok(());
    };
    state.set_jwt_svid_runtime(Some(runtime.clone())).await;
    info!(?store, "JWT-SVID client authentication is enabled");

    let token = token.clone();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(CLEANUP_PERIOD);
        tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = token.cancelled() => return,
                _ = tick.tick() => {
                    if let Err(e) = runtime.cleanup().await {
                        warn!(error = %e, "JWT-SVID replay store cleanup failed");
                    }
                }
            }
        }
    });
    Ok(())
}
