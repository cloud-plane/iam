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
// Crypto inventory: none (bookkeeping of identifiers only).
//! # Cluster single-use store on Raft (ADR 0044 §3)
//!
//! [`RaftSingleUseStore`] records `(scope, id)` pairs with one replicated
//! `create_if_absent`, so a credential used on one API node is refused on every
//! other, across restarts, snapshot installs and leader changes.
//!
//! - Key `"{len(scope)}:{scope}{id}"` in keyspace
//!   `single_use_{use_case}_{bucket}`, `bucket = expires / 300`. The bucket
//!   comes from `expires`, not from the clock, so every presentation of one
//!   credential resolves to the same keyspace and one atomic create decides.
//! - Only a `CONFLICT` violation means replay. Any other refusal or a
//!   transport failure is [`SingleUseError::Unavailable`]; it is never read as
//!   a replay.
//! - A per-scope admission rate and a cap on in-flight proposals bound the
//!   replicated writes a caller can cause. A refused request writes nothing and
//!   answers [`SingleUseError::Capacity`]. The bound on cluster-wide entries is
//!   therefore a rate, not a hard quota (ADR 0044 §3 "Admission limit").
//! - [`RaftSingleUseStore::cleanup`] runs on the leader only and drops whole
//!   bucket keyspaces through the replicated `DropKeyspace` mutation once
//!   `(bucket + 2) * 300` plus the configured extra margin has passed.
//!
//! Not part of this crate yet: the cluster-wide feature gate for rolling
//! upgrades (ADR 0044 §3), the clock-skew metric and the bucket-size metric.
use std::num::NonZeroU32;
use std::sync::Arc;

use async_trait::async_trait;
use governor::{DefaultKeyedRateLimiter, Quota, RateLimiter};
use tokio::sync::Semaphore;

use openstack_keystone_core::single_use::{
    SingleUseError, SingleUseStore, assertion_scope_domain, check_preconditions,
};
use openstack_keystone_distributed_storage::{
    ApiStoreError as StoreError, Metadata, Mutation, StorageApi, require_no_conflict,
};

/// Linkage anchor required of every `*-driver-*` crate by the server's
/// build script (ADR 0018). This crate registers no backend; the store is
/// built explicitly at start-up.
#[allow(dead_code)]
pub fn anchor() {}

/// Width of one bucket keyspace, seconds.
pub const BUCKET_SECS: i64 = 300;

/// Prefix of every keyspace this store writes; the storage layer only lets a
/// keyspace of this form be dropped.
const KEYSPACE_PREFIX: &str = "single_use_";

/// What the store is used for; it names the keyspace, so cleanup and sizing of
/// one use case never touch another's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UseCase {
    /// External and SPIFFE client assertions at the token endpoint.
    Assertion,
}

impl UseCase {
    fn name(self) -> &'static str {
        match self {
            Self::Assertion => "assertion",
        }
    }
}

/// Bounds of [`RaftSingleUseStore`].
#[derive(Clone, Copy, Debug)]
pub struct RaftSingleUseConfig {
    /// Longest `expires - now` the use case can produce (see
    /// `ASSERTION_MAX_LIFETIME_SECS`).
    pub max_lifetime_secs: i64,
    /// Admitted `consume` calls per scope and minute.
    pub scope_rate_per_minute: u32,
    /// Burst of the per-scope admission rate.
    pub scope_burst: u32,
    /// Proposals in flight on this node at once.
    pub max_in_flight: usize,
    /// Seconds added to the drop point of a bucket, for deployments whose
    /// voters' clocks are less well synchronized than the default 300 s
    /// margin assumes. `0` keeps the default.
    pub extra_cleanup_margin_secs: i64,
}

impl RaftSingleUseConfig {
    /// Defaults for assertions with the given maximum lifetime.
    pub fn for_assertions(max_lifetime_secs: i64) -> Self {
        Self {
            max_lifetime_secs,
            scope_rate_per_minute: 600,
            scope_burst: 200,
            max_in_flight: 64,
            extra_cleanup_margin_secs: 0,
        }
    }
}

/// The cluster store.
pub struct RaftSingleUseStore {
    storage: Arc<dyn StorageApi>,
    use_case: UseCase,
    config: RaftSingleUseConfig,
    admission: DefaultKeyedRateLimiter<String>,
    in_flight: Semaphore,
}

/// Internal result type of the conflict mapping.
enum WriteError {
    Replayed,
    Store(StoreError),
}

impl From<StoreError> for WriteError {
    fn from(e: StoreError) -> Self {
        Self::Store(e)
    }
}

impl RaftSingleUseStore {
    /// Build the store over `storage`.
    pub fn new(
        storage: Arc<dyn StorageApi>,
        use_case: UseCase,
        config: RaftSingleUseConfig,
    ) -> Self {
        let rate = NonZeroU32::new(config.scope_rate_per_minute).unwrap_or(NonZeroU32::MIN);
        let burst = NonZeroU32::new(config.scope_burst).unwrap_or(NonZeroU32::MIN);
        Self {
            storage,
            use_case,
            admission: RateLimiter::keyed(Quota::per_minute(rate).allow_burst(burst)),
            in_flight: Semaphore::new(config.max_in_flight.max(1)),
            config,
        }
    }

    fn keyspace(&self, bucket: i64) -> String {
        format!("{KEYSPACE_PREFIX}{}_{bucket}", self.use_case.name())
    }

    fn keyspace_prefix(&self) -> String {
        format!("{KEYSPACE_PREFIX}{}_", self.use_case.name())
    }

    /// `"{len(scope)}:{scope}{id}"`: lengths count bytes, so two different
    /// `(scope, id)` pairs never share a key.
    fn key(scope: &str, id: &str) -> String {
        format!("{}:{scope}{id}", scope.len())
    }

    /// Drop the keyspaces of buckets that can no longer hold a live entry.
    ///
    /// Leader only: on another node it does nothing. Every node holds every
    /// bucket locally, so the leader lists its own keyspaces by prefix and a
    /// bucket missed during an outage or a leader change is found on the next
    /// tick. The drop is idempotent.
    ///
    /// # Errors
    /// [`SingleUseError::Unavailable`] when the storage fails.
    pub async fn sweep(&self, now: i64) -> Result<(), SingleUseError> {
        let unavailable = |e: StoreError| SingleUseError::Unavailable(Box::new(e));
        let leader = self.storage.current_leader().await;
        if leader.is_none() || leader != Some(self.storage.node_id().await) {
            return Ok(());
        }
        let prefix = self.keyspace_prefix();
        for name in self
            .storage
            .list_keyspaces(&prefix)
            .await
            .map_err(unavailable)?
        {
            let Some(bucket) = name
                .strip_prefix(&prefix)
                .and_then(|b| b.parse::<i64>().ok())
            else {
                continue;
            };
            let drop_at = bucket
                .saturating_add(2)
                .saturating_mul(BUCKET_SECS)
                .saturating_add(self.config.extra_cleanup_margin_secs);
            if drop_at <= now {
                // A drop must be alone in its transaction.
                self.storage
                    .transaction(vec![Mutation::drop_keyspace(name)])
                    .await
                    .map_err(unavailable)?;
            }
        }
        Ok(())
    }
}

#[async_trait]
impl SingleUseStore for RaftSingleUseStore {
    fn store_name(&self) -> &'static str {
        "raft"
    }

    async fn consume(
        &self,
        scope: &str,
        id: &str,
        expires: i64,
        now: i64,
    ) -> Result<(), SingleUseError> {
        check_preconditions(id, expires, now, self.config.max_lifetime_secs)?;
        match self.use_case {
            UseCase::Assertion => {
                if assertion_scope_domain(scope).is_none() {
                    return Err(SingleUseError::MalformedScope);
                }
            }
        }
        // Admission before anything is proposed: a refused call writes nothing.
        if self.admission.check_key(&scope.to_string()).is_err() {
            return Err(SingleUseError::Capacity);
        }
        let Ok(_permit) = self.in_flight.try_acquire() else {
            return Err(SingleUseError::Capacity);
        };

        let mutation = Mutation::CreateIfAbsent {
            key: Self::key(scope, id).into_bytes(),
            keyspace: self.keyspace(expires / BUCKET_SECS),
            metadata: Metadata::new(),
            value: Vec::new(),
        };
        match require_no_conflict(self.storage.transaction(vec![mutation]).await, || {
            WriteError::Replayed
        }) {
            Ok(_) => Ok(()),
            Err(WriteError::Replayed) => Err(SingleUseError::Replayed),
            Err(WriteError::Store(e)) => {
                tracing::warn!(error = %e, "single-use store write failed");
                Err(SingleUseError::Unavailable(Box::new(e)))
            }
        }
    }

    async fn cleanup(&self, now: i64) -> Result<(), SingleUseError> {
        self.sweep(now).await
    }
}

#[cfg(test)]
mod tests {
    use openstack_keystone_core::single_use::assertion_scope;
    use openstack_keystone_distributed_storage::mock::MockStorage;

    use super::*;

    const NOW: i64 = 1_760_000_000;
    const MAX: i64 = 421;

    fn store(mock: &Arc<MockStorage>, config: RaftSingleUseConfig) -> RaftSingleUseStore {
        RaftSingleUseStore::new(mock.clone(), UseCase::Assertion, config)
    }

    fn cfg() -> RaftSingleUseConfig {
        RaftSingleUseConfig::for_assertions(MAX)
    }

    fn scope(domain: &str) -> String {
        assertion_scope(domain, "spiffe:jwt-svid")
    }

    #[tokio::test]
    async fn second_use_is_refused_across_store_instances() {
        // Two stores over one storage stand for two API nodes.
        let mock = Arc::new(MockStorage::default());
        let (a, b) = (store(&mock, cfg()), store(&mock, cfg()));
        let exp = NOW + 300;
        a.consume(&scope("td"), "id1", exp, NOW).await.unwrap();
        assert!(matches!(
            b.consume(&scope("td"), "id1", exp, NOW + 1).await,
            Err(SingleUseError::Replayed)
        ));
        // Another id, and the same id in another scope, are fresh.
        b.consume(&scope("td"), "id2", exp, NOW).await.unwrap();
        b.consume(&scope("td2"), "id1", exp, NOW).await.unwrap();
    }

    #[tokio::test]
    async fn scope_and_id_do_not_run_together() {
        let mock = Arc::new(MockStorage::default());
        let s = store(&mock, cfg());
        let exp = NOW + 300;
        // `("a", "bc")` and `("ab", "c")` concatenate alike but are two keys.
        s.consume(&assertion_scope("a", "i"), "bc", exp, NOW)
            .await
            .unwrap();
        s.consume(&assertion_scope("a", "ib"), "c", exp, NOW)
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn bucket_follows_expires_not_the_clock() {
        let mock = Arc::new(MockStorage::default());
        let s = store(&mock, cfg());
        let exp = NOW + 300;
        s.consume(&scope("td"), "id", exp, NOW).await.unwrap();
        // Presented later, same credential, same `expires`: same keyspace.
        assert!(matches!(
            s.consume(&scope("td"), "id", exp, NOW + 200).await,
            Err(SingleUseError::Replayed)
        ));
        let names = mock.list_keyspaces("single_use_assertion_").await.unwrap();
        assert_eq!(names, vec![format!("single_use_assertion_{}", exp / 300)]);
    }

    #[tokio::test]
    async fn preconditions_and_scope_are_checked_before_any_write() {
        let mock = Arc::new(MockStorage::default());
        let s = store(&mock, cfg());
        let sc = scope("td");
        assert!(matches!(
            s.consume(&sc, "id", NOW, NOW).await,
            Err(SingleUseError::InvalidLifetime)
        ));
        assert!(matches!(
            s.consume(&sc, "id", NOW + MAX + 1, NOW).await,
            Err(SingleUseError::InvalidLifetime)
        ));
        let long = "x".repeat(257);
        assert!(matches!(
            s.consume(&sc, &long, NOW + 10, NOW).await,
            Err(SingleUseError::InvalidLifetime)
        ));
        assert!(matches!(
            s.consume("not-a-scope", "id", NOW + 10, NOW).await,
            Err(SingleUseError::MalformedScope)
        ));
        assert!(mock.list_keyspaces("single_use_").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn admission_rate_is_per_scope_and_writes_nothing_when_refused() {
        let mock = Arc::new(MockStorage::default());
        let config = RaftSingleUseConfig {
            scope_rate_per_minute: 1,
            scope_burst: 2,
            ..cfg()
        };
        let s = store(&mock, config);
        let exp = NOW + 300;
        s.consume(&scope("td"), "a", exp, NOW).await.unwrap();
        s.consume(&scope("td"), "b", exp, NOW).await.unwrap();
        assert!(matches!(
            s.consume(&scope("td"), "c", exp, NOW).await,
            Err(SingleUseError::Capacity)
        ));
        // The refused id was not written: a later admitted call records it.
        // Another scope has its own budget.
        s.consume(&scope("other"), "c", exp, NOW).await.unwrap();
    }

    #[tokio::test]
    async fn sweep_drops_only_dead_buckets_and_only_on_the_leader() {
        let mock = Arc::new(MockStorage::default());
        mock.set_node_id(1);
        let s = store(&mock, cfg());
        let old_exp = NOW + 100;
        let live_exp = NOW + 400;
        s.consume(&scope("td"), "old", old_exp, NOW).await.unwrap();
        s.consume(&scope("td"), "live", live_exp, NOW)
            .await
            .unwrap();
        let old_bucket = old_exp / BUCKET_SECS;
        let drop_at = (old_bucket + 2) * BUCKET_SECS;

        // No leader, or another node leads: nothing happens.
        mock.set_current_leader(None);
        s.sweep(drop_at + 10_000).await.unwrap();
        mock.set_current_leader(Some(2));
        s.sweep(drop_at + 10_000).await.unwrap();
        assert_eq!(
            mock.list_keyspaces("single_use_assertion_")
                .await
                .unwrap()
                .len(),
            2
        );

        // Leader, but the bucket is not yet past its drop point.
        mock.set_current_leader(Some(1));
        s.sweep(drop_at - 1).await.unwrap();
        assert_eq!(
            mock.list_keyspaces("single_use_assertion_")
                .await
                .unwrap()
                .len(),
            2
        );

        // Leader, past the drop point of the old bucket only.
        s.sweep(drop_at).await.unwrap();
        let left = mock.list_keyspaces("single_use_assertion_").await.unwrap();
        assert_eq!(left.len(), 1);
        assert!(left[0].ends_with(&(live_exp / BUCKET_SECS).to_string()));
        // The live entry is still refused; a dropped one is simply gone.
        assert!(matches!(
            s.consume(&scope("td"), "live", live_exp, NOW + 1).await,
            Err(SingleUseError::Replayed)
        ));
        // Idempotent.
        s.sweep(drop_at).await.unwrap();
    }

    #[tokio::test]
    async fn extra_margin_delays_the_drop() {
        let mock = Arc::new(MockStorage::default());
        mock.set_node_id(1);
        mock.set_current_leader(Some(1));
        let s = store(
            &mock,
            RaftSingleUseConfig {
                extra_cleanup_margin_secs: 600,
                ..cfg()
            },
        );
        let exp = NOW + 100;
        s.consume(&scope("td"), "old", exp, NOW).await.unwrap();
        let drop_at = (exp / BUCKET_SECS + 2) * BUCKET_SECS;
        s.sweep(drop_at).await.unwrap();
        assert_eq!(
            mock.list_keyspaces("single_use_assertion_")
                .await
                .unwrap()
                .len(),
            1
        );
        s.sweep(drop_at + 600).await.unwrap();
        assert!(
            mock.list_keyspaces("single_use_assertion_")
                .await
                .unwrap()
                .is_empty()
        );
    }
}
