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
//! # Invitation provider API.

use async_trait::async_trait;

use openstack_keystone_core_types::invitation::*;

use crate::auth::ExecutionContext;
use crate::invitation::InvitationProviderError;

/// Managing invitations (ADR 0046).
#[async_trait]
pub trait InvitationApi: Send + Sync {
    /// Create an invitation on behalf of the authenticated caller, who becomes
    /// the inviter. Returns the record and the token, shown once.
    async fn create_invitation<'a>(
        &self,
        ctx: &ExecutionContext<'a>,
        data: InvitationCreate,
    ) -> Result<InvitationCreated, InvitationProviderError>;

    /// Fetch an invitation by its `(domain_id, id)` coordinate.
    async fn get_invitation<'a>(
        &self,
        ctx: &ExecutionContext<'a>,
        domain_id: &'a str,
        id: &'a str,
    ) -> Result<Option<Invitation>, InvitationProviderError>;

    /// List invitations matching every set filter.
    async fn list_invitations<'a>(
        &self,
        ctx: &ExecutionContext<'a>,
        params: &InvitationListParameters,
    ) -> Result<Vec<Invitation>, InvitationProviderError>;

    /// Revoke a pending invitation.
    async fn revoke_invitation<'a>(
        &self,
        ctx: &ExecutionContext<'a>,
        domain_id: &'a str,
        id: &'a str,
    ) -> Result<Invitation, InvitationProviderError>;
}
