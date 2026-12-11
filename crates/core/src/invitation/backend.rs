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
//! # Invitation provider: Backends.
use async_trait::async_trait;

use openstack_keystone_core_types::invitation::*;

use crate::invitation::InvitationProviderError;
use crate::keystone::ServiceState;

/// Invitation Backend trait (ADR 0046 §1).
#[cfg_attr(test, mockall::automock)]
#[async_trait]
pub trait InvitationBackend: Send + Sync {
    /// Persist a new invitation and its index entries.
    async fn create_invitation(
        &self,
        state: &ServiceState,
        invitation: Invitation,
    ) -> Result<Invitation, InvitationProviderError>;

    /// Fetch an invitation by its `(domain_id, id)` coordinate.
    async fn get_invitation<'a>(
        &self,
        state: &ServiceState,
        domain_id: &'a str,
        id: &'a str,
    ) -> Result<Option<Invitation>, InvitationProviderError>;

    /// Fetch an invitation by the SHA-256 of its token.
    async fn get_invitation_by_token_hash<'a>(
        &self,
        state: &ServiceState,
        token_hash: &'a [u8; 32],
    ) -> Result<Option<Invitation>, InvitationProviderError>;

    /// List the invitations naming `user` as the invitee, in every state.
    async fn list_invitations_for_user<'a>(
        &self,
        state: &ServiceState,
        user: &'a UserRef,
    ) -> Result<Vec<Invitation>, InvitationProviderError>;

    /// List invitations matching every set filter, ordered by id.
    async fn list_invitations(
        &self,
        state: &ServiceState,
        params: &InvitationListParameters,
    ) -> Result<Vec<Invitation>, InvitationProviderError>;

    /// Replace the stored record with `invitation` (compare-and-set). Fails
    /// with `Conflict` when the stored version is not
    /// `invitation.version - 1`.
    async fn update_invitation(
        &self,
        state: &ServiceState,
        invitation: Invitation,
    ) -> Result<Invitation, InvitationProviderError>;

    /// Hard-delete an invitation and its index entries (retention sweep).
    async fn delete_invitation<'a>(
        &self,
        state: &ServiceState,
        domain_id: &'a str,
        id: &'a str,
    ) -> Result<(), InvitationProviderError>;
}
