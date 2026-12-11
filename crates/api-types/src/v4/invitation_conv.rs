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
//! Invitation conversion implementations.

use openstack_keystone_core_types::invitation as core;

use crate::v4::invitation as api;

impl From<core::UserRef> for api::UserRef {
    fn from(value: core::UserRef) -> Self {
        Self {
            issuer: value.issuer,
            user_id: value.user_id,
        }
    }
}

impl From<api::UserRef> for core::UserRef {
    fn from(value: api::UserRef) -> Self {
        Self {
            issuer: value.issuer,
            user_id: value.user_id,
        }
    }
}

impl From<core::InviteeHint> for api::Invitee {
    fn from(value: core::InviteeHint) -> Self {
        match value {
            core::InviteeHint::Email { .. } => Self::Email,
            core::InviteeHint::LinkOnly => Self::LinkOnly,
            core::InviteeHint::User { user } => Self::User { user: user.into() },
        }
    }
}

impl From<api::InviteeCreate> for core::InviteeCreate {
    fn from(value: api::InviteeCreate) -> Self {
        match value {
            api::InviteeCreate::Email { email } => Self::Email { email },
            api::InviteeCreate::LinkOnly => Self::LinkOnly,
            api::InviteeCreate::User { user } => Self::User { user: user.into() },
        }
    }
}

impl From<core::InvitationGrant> for api::InvitationGrant {
    fn from(value: core::InvitationGrant) -> Self {
        match value {
            core::InvitationGrant::Domain { role_ids } => Self::Domain { role_ids },
            core::InvitationGrant::Project {
                project_id,
                role_ids,
            } => Self::Project {
                project_id,
                role_ids,
            },
            core::InvitationGrant::Group { group_id } => Self::Group { group_id },
        }
    }
}

impl From<api::InvitationGrant> for core::InvitationGrant {
    fn from(value: api::InvitationGrant) -> Self {
        match value {
            api::InvitationGrant::Domain { role_ids } => Self::Domain { role_ids },
            api::InvitationGrant::Project {
                project_id,
                role_ids,
            } => Self::Project {
                project_id,
                role_ids,
            },
            api::InvitationGrant::Group { group_id } => Self::Group { group_id },
        }
    }
}

impl From<core::InvitationState> for api::InvitationState {
    fn from(value: core::InvitationState) -> Self {
        match value {
            core::InvitationState::Pending => Self::Pending,
            core::InvitationState::Accepting => Self::Accepting,
            core::InvitationState::Accepted => Self::Accepted,
            core::InvitationState::Declined => Self::Declined,
            core::InvitationState::Revoked => Self::Revoked,
            core::InvitationState::Expired => Self::Expired,
        }
    }
}

impl From<api::InvitationState> for core::InvitationState {
    fn from(value: api::InvitationState) -> Self {
        match value {
            api::InvitationState::Pending => Self::Pending,
            api::InvitationState::Accepting => Self::Accepting,
            api::InvitationState::Accepted => Self::Accepted,
            api::InvitationState::Declined => Self::Declined,
            api::InvitationState::Revoked => Self::Revoked,
            api::InvitationState::Expired => Self::Expired,
        }
    }
}

impl From<core::Invitation> for api::Invitation {
    fn from(value: core::Invitation) -> Self {
        Self {
            accepted_by: value.accepted_by.map(Into::into),
            created_at: value.created_at,
            domain_id: value.domain_id,
            ended_at: value.ended_at,
            expires_at: value.expires_at,
            grants: value.grants.into_iter().map(Into::into).collect(),
            id: value.id,
            invited_by: value.invited_by.into(),
            invitee: value.invitee.into(),
            state: value.state.into(),
        }
    }
}

impl api::InvitationCreate {
    /// Provider input for the target `domain_id`.
    pub fn into_core(self, domain_id: &str) -> core::InvitationCreate {
        core::InvitationCreate {
            domain_id: domain_id.to_string(),
            invitee: self.invitee.into(),
            grants: self.grants.into_iter().map(Into::into).collect(),
            lifetime_secs: self.lifetime_secs,
            max_auth_age_secs: self.max_auth_age_secs,
        }
    }
}

impl From<core::InvitationPreview> for api::InvitationPreview {
    fn from(value: core::InvitationPreview) -> Self {
        Self {
            domain_name: value.domain_name,
            expires_at: value.expires_at,
            role_names: value.role_names,
        }
    }
}
