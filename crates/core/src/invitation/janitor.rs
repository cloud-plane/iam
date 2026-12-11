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
//! Invitation janitor (ADR 0046 §4, §9): moves lapsed pending invitations to
//! `expired`, rolls stuck `accepting` invitations forward, and deletes ended
//! invitations after `[invitations] retention`.
//!
//! Expiry is enforced at accept regardless; the janitor keeps the stored state
//! honest and bounds storage. Same leader-gated pattern as
//! [`crate::service_grant::janitor`]: [`spawn`] runs on every node,
//! [`sweep_if_leader`] only works on the current Raft leader.

use std::time::Duration;

use tracing::{info, warn};

use openstack_keystone_core_types::invitation::{InvitationProviderError, InvitationSweepReport};

use crate::auth::ExecutionContext;
use crate::keystone::ServiceState;

/// Run one sweep over every invitation.
pub async fn run_once(
    state: &ServiceState,
) -> Result<InvitationSweepReport, InvitationProviderError> {
    state
        .provider
        .get_invitation_provider()
        .sweep_invitations(&ExecutionContext::internal(state))
        .await
}

/// Run one sweep if this node is the current Raft leader; `None` otherwise.
pub async fn sweep_if_leader(
    state: &ServiceState,
) -> Option<Result<InvitationSweepReport, InvitationProviderError>> {
    let storage = state.storage.as_deref()?;
    if storage.current_leader().await != Some(storage.node_id().await) {
        return None;
    }
    Some(run_once(state).await)
}

/// Spawn the leader-gated sweep loop, on the `[invitations] janitor_interval`
/// re-read every tick. Does nothing while invitations are disabled.
pub fn spawn(state: ServiceState) {
    tokio::spawn(async move {
        let mut interval = tokio::time::interval(configured_interval(&state).await);
        loop {
            interval.tick().await;
            let period = configured_interval(&state).await;
            if interval.period() != period {
                interval = tokio::time::interval(period);
                continue;
            }
            if !state.config_manager.config.read().await.invitations.enabled {
                continue;
            }
            match sweep_if_leader(&state).await {
                Some(Ok(report)) if report != InvitationSweepReport::default() => info!(
                    expired = report.expired,
                    completed = report.completed,
                    deleted = report.deleted,
                    errors = report.errors,
                    "invitation janitor: sweep complete"
                ),
                Some(Ok(_)) | None => {}
                Some(Err(e)) => warn!(error = %e, "invitation janitor: sweep aborted"),
            }
        }
    });
}

async fn configured_interval(state: &ServiceState) -> Duration {
    let secs = state
        .config_manager
        .config
        .read()
        .await
        .invitations
        .janitor_interval;
    // `tokio::time::interval` panics on a zero period.
    Duration::from_secs(secs.max(1))
}
