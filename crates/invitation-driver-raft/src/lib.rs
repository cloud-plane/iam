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
//! # Raft driver for invitations (ADR 0046)
//!
//! Primary records live in the `data` keyspace under
//! `invitation:v1:<domain_id>:<id>`. A payload-free index key resolves an
//! invitation by the hex SHA-256 of its token:
//!
//! - `invitation:token_idx:v1:<token_hash_hex>:<domain_id>:<id>`
//!
//! - `invitation:user_idx:v1:<user_id>:<domain_id>:<id>`: invitations that name
//!   a user as the invitee, so a user lists only invitations addressed to them
//!   by touching only their own keys. Email and link-only invitations have no
//!   such entry.
//!
//! The record and its index keys are written and removed in one transaction.
//! IDs never contain `:` (UUIDs and Keystone ids), so the key segments split
//! unambiguously.

use async_trait::async_trait;
use std::sync::Arc;

use openstack_keystone_core::invitation::InvitationProviderError;
use openstack_keystone_core::invitation::backend::InvitationBackend;
use openstack_keystone_core::keystone::ServiceState;
use openstack_keystone_core::plugin_manager::BackendRegistration;
use openstack_keystone_core_types::invitation::*;
use openstack_keystone_distributed_storage::{
    Metadata, StorageApi, StoreDataEnvelope, StoreError, require_no_conflict,
    store_command::Mutation,
};

const PRIMARY: &str = "invitation:v1:";
const TOKEN_IDX: &str = "invitation:token_idx:v1:";
const USER_IDX: &str = "invitation:user_idx:v1:";

/// Raft invitation backend.
#[derive(Default)]
pub struct RaftInvitationBackend {}

fn hex(hash: &[u8; 32]) -> String {
    hash.iter().map(|b| format!("{b:02x}")).collect()
}

impl RaftInvitationBackend {
    fn primary_key(domain_id: &str, id: &str) -> String {
        format!("{PRIMARY}{domain_id}:{id}")
    }

    fn token_key(invitation: &Invitation) -> String {
        format!(
            "{TOKEN_IDX}{}:{}:{}",
            hex(&invitation.token_hash),
            invitation.domain_id,
            invitation.id
        )
    }

    /// Every index key of the record: the token hash, and the named invitee.
    fn index_keys(invitation: &Invitation) -> Vec<String> {
        let mut keys = vec![Self::token_key(invitation)];
        if let InviteeHint::User { user } = &invitation.invitee {
            keys.push(format!(
                "{USER_IDX}{}:{}:{}",
                user.user_id, invitation.domain_id, invitation.id
            ));
        }
        keys
    }

    async fn list_for_user_impl(
        &self,
        storage: &dyn StorageApi,
        user: &UserRef,
    ) -> Result<Vec<Invitation>, StoreError> {
        let prefix = format!("{USER_IDX}{}:", user.user_id);
        let mut found = Vec::new();
        for key in storage.prefix_index(prefix.as_bytes()).await? {
            let Some((domain_id, id)) = key
                .get(prefix.len()..)
                .and_then(|rest| rest.split_once(':'))
            else {
                continue;
            };
            if let Some(env) = self.get_impl(storage, domain_id, id).await? {
                // The index omits the issuer: filter on the record.
                if env.data.invitee == (InviteeHint::User { user: user.clone() }) {
                    found.push(env.data);
                }
            }
        }
        found.sort_by(|a, b| a.id.cmp(&b.id));
        Ok(found)
    }

    async fn get_impl(
        &self,
        storage: &dyn StorageApi,
        domain_id: &str,
        id: &str,
    ) -> Result<Option<StoreDataEnvelope<Invitation>>, StoreError> {
        Ok(storage
            .get_by_key(Self::primary_key(domain_id, id).as_bytes(), None)
            .await?
            .map(|env| env.try_deserialize::<Invitation>())
            .transpose()?)
    }

    async fn get_by_token_hash_impl(
        &self,
        storage: &dyn StorageApi,
        token_hash: &[u8; 32],
    ) -> Result<Option<Invitation>, StoreError> {
        let prefix = format!("{TOKEN_IDX}{}:", hex(token_hash));
        for key in storage.prefix_index(prefix.as_bytes()).await? {
            let Some((domain_id, id)) = key
                .get(prefix.len()..)
                .and_then(|rest| rest.split_once(':'))
            else {
                continue;
            };
            if let Some(env) = self.get_impl(storage, domain_id, id).await? {
                return Ok(Some(env.data));
            }
        }
        Ok(None)
    }

    async fn create_impl(
        &self,
        storage: &dyn StorageApi,
        invitation: Invitation,
    ) -> Result<Invitation, StoreError> {
        let primary_key = Self::primary_key(&invitation.domain_id, &invitation.id);
        let mut mutations = vec![Mutation::create_if_absent(
            primary_key.clone(),
            invitation.clone(),
            Metadata::new(),
            None::<&str>,
        )?];
        mutations.extend(
            Self::index_keys(&invitation)
                .into_iter()
                .map(Mutation::set_index),
        );
        let id = invitation.id.clone();
        require_no_conflict(storage.transaction(mutations).await, move || {
            StoreError::Conflict {
                subject: primary_key,
                description: format!("invitation {id} already exists"),
            }
        })?;
        Ok(invitation)
    }

    async fn update_impl(
        &self,
        storage: &dyn StorageApi,
        invitation: Invitation,
    ) -> Result<Invitation, StoreError> {
        let key = Self::primary_key(&invitation.domain_id, &invitation.id);
        let curr = self
            .get_impl(storage, &invitation.domain_id, &invitation.id)
            .await?
            .ok_or_else(not_found)?;
        if curr.data.version + 1 != invitation.version {
            return Err(StoreError::Conflict {
                subject: key,
                description: format!(
                    "invitation {} is at version {}, not {}",
                    invitation.id,
                    curr.data.version,
                    invitation.version.saturating_sub(1)
                ),
            });
        }
        // Only lifecycle fields change: state, claim, end time, delivery. The
        // token hash is the index key, and who invited whom to what never
        // changes after creation.
        let immutable_changed = curr.data.token_hash != invitation.token_hash
            || curr.data.invited_by != invitation.invited_by
            || curr.data.invitee != invitation.invitee
            || curr.data.grants != invitation.grants
            || curr.data.created_at != invitation.created_at
            || curr.data.expires_at != invitation.expires_at
            || curr.data.max_auth_age_secs != invitation.max_auth_age_secs;
        if immutable_changed || curr.data.domain_id != invitation.domain_id {
            return Err(StoreError::Conflict {
                subject: key,
                description: "only the lifecycle fields of an invitation can change".to_string(),
            });
        }
        if curr.data.state != invitation.state && !curr.data.state.can_become(invitation.state) {
            return Err(StoreError::Conflict {
                subject: key,
                description: format!(
                    "invitation {} cannot move from {:?} to {:?}",
                    invitation.id, curr.data.state, invitation.state
                ),
            });
        }
        storage
            .set_value(
                key,
                StoreDataEnvelope {
                    data: rmp_serde::to_vec(&invitation)?,
                    metadata: curr.metadata.new_revision(),
                },
                None,
                Some(curr.metadata.revision),
            )
            .await?;
        Ok(invitation)
    }

    async fn delete_impl(
        &self,
        storage: &dyn StorageApi,
        domain_id: &str,
        id: &str,
    ) -> Result<(), StoreError> {
        let Some(curr) = self.get_impl(storage, domain_id, id).await? else {
            return Err(not_found());
        };
        let subject = Self::primary_key(domain_id, id);
        let mut mutations = vec![Mutation::remove(
            subject.clone(),
            None::<&str>,
            Some(curr.metadata.revision),
        )];
        mutations.extend(
            Self::index_keys(&curr.data)
                .into_iter()
                .map(Mutation::remove_index),
        );
        require_no_conflict(storage.transaction(mutations).await, move || {
            StoreError::Conflict {
                subject,
                description: "invitation changed concurrently".to_string(),
            }
        })?;
        Ok(())
    }

    async fn list_impl(
        &self,
        storage: &dyn StorageApi,
        params: &InvitationListParameters,
    ) -> Result<Vec<Invitation>, StoreError> {
        let prefix = match &params.domain_id {
            Some(domain_id) => format!("{PRIMARY}{domain_id}:"),
            None => PRIMARY.to_string(),
        };
        let mut found: Vec<Invitation> = Vec::new();
        for (_, env) in storage.prefix(prefix.as_bytes(), None).await? {
            found.push(env.try_deserialize::<Invitation>()?.data);
        }
        found.retain(|i| {
            params.domain_id.as_ref().is_none_or(|d| &i.domain_id == d)
                && params.state.is_none_or(|s| i.state == s)
        });
        found.sort_by(|a, b| a.id.cmp(&b.id));
        found.dedup_by(|a, b| a.id == b.id);
        if let Some(marker) = &params.pagination.marker {
            if params.pagination.page_reverse {
                found.retain(|x| x.id.as_str() < marker.as_str());
            } else {
                found.retain(|x| x.id.as_str() > marker.as_str());
            }
        }
        if let Some(limit) = params.pagination.limit {
            let limit = usize::try_from(limit)
                .unwrap_or(usize::MAX)
                .saturating_add(1);
            if params.pagination.page_reverse {
                if found.len() > limit {
                    found = found.split_off(found.len() - limit);
                }
            } else {
                found.truncate(limit);
            }
        }
        Ok(found)
    }
}

/// Sentinel for a missing record, mapped by [`map_err`].
fn not_found() -> StoreError {
    StoreError::IO {
        source: std::io::Error::new(std::io::ErrorKind::NotFound, "not found"),
    }
}

/// Map a storage error to the provider error.
fn map_err(e: StoreError, id: &str) -> InvitationProviderError {
    match e {
        StoreError::IO { source } if source.kind() == std::io::ErrorKind::NotFound => {
            InvitationProviderError::NotFound(id.to_string())
        }
        StoreError::Conflict { description, .. } => InvitationProviderError::Conflict(description),
        e => InvitationProviderError::raft(e),
    }
}

fn storage(state: &ServiceState) -> Result<&dyn StorageApi, InvitationProviderError> {
    state
        .storage
        .as_deref()
        .map(|s| s as &dyn StorageApi)
        .ok_or(InvitationProviderError::RaftNotAvailable)
}

#[async_trait]
impl InvitationBackend for RaftInvitationBackend {
    #[tracing::instrument(name = "driver.raft.invitation.create", level = "debug", skip_all)]
    async fn create_invitation(
        &self,
        state: &ServiceState,
        invitation: Invitation,
    ) -> Result<Invitation, InvitationProviderError> {
        let id = invitation.id.clone();
        self.create_impl(storage(state)?, invitation)
            .await
            .map_err(|e| map_err(e, &id))
    }

    #[tracing::instrument(name = "driver.raft.invitation.get", level = "debug", skip_all, fields(domain_id = %domain_id, id = %id))]
    async fn get_invitation<'a>(
        &self,
        state: &ServiceState,
        domain_id: &'a str,
        id: &'a str,
    ) -> Result<Option<Invitation>, InvitationProviderError> {
        Ok(self
            .get_impl(storage(state)?, domain_id, id)
            .await
            .map_err(|e| map_err(e, id))?
            .map(|env| env.data))
    }

    #[tracing::instrument(
        name = "driver.raft.invitation.get_by_token_hash",
        level = "debug",
        skip_all
    )]
    async fn get_invitation_by_token_hash<'a>(
        &self,
        state: &ServiceState,
        token_hash: &'a [u8; 32],
    ) -> Result<Option<Invitation>, InvitationProviderError> {
        self.get_by_token_hash_impl(storage(state)?, token_hash)
            .await
            .map_err(|e| map_err(e, "token"))
    }

    #[tracing::instrument(
        name = "driver.raft.invitation.list_for_user",
        level = "debug",
        skip_all
    )]
    async fn list_invitations_for_user<'a>(
        &self,
        state: &ServiceState,
        user: &'a UserRef,
    ) -> Result<Vec<Invitation>, InvitationProviderError> {
        self.list_for_user_impl(storage(state)?, user)
            .await
            .map_err(|e| map_err(e, "list"))
    }

    #[tracing::instrument(name = "driver.raft.invitation.list", level = "debug", skip_all, fields(params = ?params))]
    async fn list_invitations(
        &self,
        state: &ServiceState,
        params: &InvitationListParameters,
    ) -> Result<Vec<Invitation>, InvitationProviderError> {
        self.list_impl(storage(state)?, params)
            .await
            .map_err(|e| map_err(e, "list"))
    }

    #[tracing::instrument(name = "driver.raft.invitation.update", level = "debug", skip_all)]
    async fn update_invitation(
        &self,
        state: &ServiceState,
        invitation: Invitation,
    ) -> Result<Invitation, InvitationProviderError> {
        let id = invitation.id.clone();
        self.update_impl(storage(state)?, invitation)
            .await
            .map_err(|e| map_err(e, &id))
    }

    #[tracing::instrument(name = "driver.raft.invitation.delete", level = "debug", skip_all, fields(domain_id = %domain_id, id = %id))]
    async fn delete_invitation<'a>(
        &self,
        state: &ServiceState,
        domain_id: &'a str,
        id: &'a str,
    ) -> Result<(), InvitationProviderError> {
        self.delete_impl(storage(state)?, domain_id, id)
            .await
            .map_err(|e| map_err(e, id))
    }
}

/// Linkage anchor -- see ADR-0018.
#[allow(dead_code)]
pub fn anchor() {}

inventory::submit! {
    BackendRegistration::<dyn InvitationBackend> {
        name: "raft",
        selected: |_| true,
        build: |_cfg| Box::pin(async {
            Ok(Arc::new(RaftInvitationBackend::default()) as Arc<dyn InvitationBackend>)
        }),
    }
}

#[cfg(test)]
mod tests {
    use chrono::{DateTime, Duration, Utc};
    use openstack_keystone_distributed_storage::mock::MockStorage;

    use super::*;

    fn invitation(id: &str, domain: &str, hash: u8) -> Invitation {
        let now = DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap();
        Invitation {
            id: id.into(),
            version: 1,
            domain_id: domain.into(),
            invited_by: UserRef {
                issuer: "local".into(),
                user_id: "u1".into(),
            },
            invitee: InviteeHint::LinkOnly,
            grants: vec![InvitationGrant::Domain {
                role_ids: vec!["member".into()],
            }],
            state: InvitationState::Pending,
            created_at: now,
            expires_at: now + Duration::hours(72),
            ended_at: None,
            max_auth_age_secs: DEFAULT_MAX_AUTH_AGE_SECS,
            accepted_by: None,
            claimed_at: None,
            token_hash: [hash; 32],
            delivery: DeliveryState::None,
        }
    }

    async fn seeded() -> (RaftInvitationBackend, MockStorage) {
        let backend = RaftInvitationBackend::default();
        let storage = MockStorage::default();
        for i in [
            invitation("i1", "d1", 1),
            invitation("i2", "d1", 2),
            invitation("i3", "d2", 3),
        ] {
            backend.create_impl(&storage, i).await.unwrap();
        }
        (backend, storage)
    }

    #[test]
    fn test_msgpack_roundtrip() {
        let mut i = invitation("i1", "d1", 1);
        i.invitee = InviteeHint::Email {
            email_hash: "abc".into(),
        };
        let bytes = rmp_serde::to_vec(&i).unwrap();
        let parsed: Invitation = rmp_serde::from_slice(&bytes).unwrap();
        assert_eq!(parsed, i);
    }

    #[tokio::test]
    async fn test_create_get_and_duplicate() {
        let (backend, storage) = seeded().await;
        let got = backend.get_impl(&storage, "d1", "i1").await.unwrap();
        assert_eq!(got.map(|e| e.data), Some(invitation("i1", "d1", 1)));
        assert!(
            backend
                .get_impl(&storage, "d2", "i1")
                .await
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            backend
                .create_impl(&storage, invitation("i1", "d1", 9))
                .await,
            Err(StoreError::Conflict { .. })
        ));
    }

    #[tokio::test]
    async fn test_lookup_by_token_hash() {
        let (backend, storage) = seeded().await;
        let found = backend
            .get_by_token_hash_impl(&storage, &[2; 32])
            .await
            .unwrap();
        assert_eq!(found.map(|i| i.id), Some("i2".to_string()));
        assert!(
            backend
                .get_by_token_hash_impl(&storage, &[7; 32])
                .await
                .unwrap()
                .is_none()
        );
    }

    #[tokio::test]
    async fn test_list_filters_and_pagination() {
        let (backend, storage) = seeded().await;
        let all = backend
            .list_impl(&storage, &InvitationListParameters::default())
            .await
            .unwrap();
        assert_eq!(all.len(), 3);
        let d1 = backend
            .list_impl(
                &storage,
                &InvitationListParameters {
                    domain_id: Some("d1".into()),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            d1.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(),
            ["i1", "i2"]
        );
        let revoked = backend
            .list_impl(
                &storage,
                &InvitationListParameters {
                    state: Some(InvitationState::Revoked),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(revoked.is_empty());
    }

    #[tokio::test]
    async fn test_update_is_compare_and_set() {
        let (backend, storage) = seeded().await;
        let current = invitation("i1", "d1", 1);
        let next = current
            .clone()
            .transition(InvitationState::Revoked, Utc::now())
            .unwrap();
        let stored = backend.update_impl(&storage, next.clone()).await.unwrap();
        assert_eq!(stored.state, InvitationState::Revoked);
        // A second writer holding the old version loses.
        let stale = current
            .transition(InvitationState::Declined, Utc::now())
            .unwrap();
        assert!(matches!(
            backend.update_impl(&storage, stale).await,
            Err(StoreError::Conflict { .. })
        ));
        // The token hash cannot change.
        let mut tampered = next.transition(InvitationState::Revoked, Utc::now());
        assert!(tampered.is_none());
        tampered = invitation("i2", "d1", 2).transition(InvitationState::Revoked, Utc::now());
        if let Some(t) = tampered.as_mut() {
            t.token_hash = [9; 32];
        }
        assert!(matches!(
            backend.update_impl(&storage, tampered.unwrap()).await,
            Err(StoreError::Conflict { .. })
        ));
        // Neither can the grants.
        let mut widened = invitation("i2", "d1", 2)
            .transition(InvitationState::Revoked, Utc::now())
            .unwrap();
        widened.grants = vec![InvitationGrant::Domain {
            role_ids: vec!["admin".into()],
        }];
        assert!(matches!(
            backend.update_impl(&storage, widened).await,
            Err(StoreError::Conflict { .. })
        ));
    }

    #[tokio::test]
    async fn test_list_for_user_touches_only_own_keys() {
        let backend = RaftInvitationBackend::default();
        let storage = MockStorage::default();
        let user = |id: &str| UserRef {
            issuer: "local".into(),
            user_id: id.into(),
        };
        for (id, domain, hash, invitee) in [
            ("i1", "d1", 1, InviteeHint::User { user: user("u1") }),
            ("i2", "d2", 2, InviteeHint::User { user: user("u1") }),
            ("i3", "d1", 3, InviteeHint::User { user: user("u2") }),
            ("i4", "d1", 4, InviteeHint::LinkOnly),
            (
                "i5",
                "d1",
                5,
                InviteeHint::Email {
                    email_hash: "ab".into(),
                },
            ),
        ] {
            let mut i = invitation(id, domain, hash);
            i.invitee = invitee;
            backend.create_impl(&storage, i).await.unwrap();
        }
        let mine = backend
            .list_for_user_impl(&storage, &user("u1"))
            .await
            .unwrap();
        assert_eq!(
            mine.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(),
            ["i1", "i2"]
        );
        // Another issuer with the same user id sees nothing.
        let foreign = UserRef {
            issuer: "other".into(),
            user_id: "u1".into(),
        };
        assert!(
            backend
                .list_for_user_impl(&storage, &foreign)
                .await
                .unwrap()
                .is_empty()
        );
        // Deleting removes the user index entry too.
        backend.delete_impl(&storage, "d1", "i1").await.unwrap();
        let mine = backend
            .list_for_user_impl(&storage, &user("u1"))
            .await
            .unwrap();
        assert_eq!(mine.len(), 1);
    }

    #[tokio::test]
    async fn test_delete_removes_record_and_token_index() {
        let (backend, storage) = seeded().await;
        backend.delete_impl(&storage, "d1", "i1").await.unwrap();
        assert!(
            backend
                .get_impl(&storage, "d1", "i1")
                .await
                .unwrap()
                .is_none()
        );
        assert!(
            backend
                .get_by_token_hash_impl(&storage, &[1; 32])
                .await
                .unwrap()
                .is_none()
        );
        assert!(matches!(
            backend.delete_impl(&storage, "d1", "i1").await,
            Err(StoreError::IO { .. })
        ));
    }
}
