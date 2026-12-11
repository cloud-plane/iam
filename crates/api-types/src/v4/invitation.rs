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
//! Domain member invitation API types (ADR 0046).

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
#[cfg(feature = "validate")]
use validator::Validate;

/// A principal reference.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct UserRef {
    /// Issuing authority.
    pub issuer: String,
    /// User id within the issuer.
    pub user_id: String,
}

/// The invitee as supplied at creation.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InviteeCreate {
    /// Delivery address and match constraint. Not an identity.
    Email {
        /// The address.
        email: String,
    },
    /// Whoever authenticates and redeems the link first.
    LinkOnly,
    /// A named user; only that user may accept.
    User {
        /// The named user.
        user: UserRef,
    },
}

/// The invitee as reported back. An email address is never returned.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Invitee {
    /// Constrained to a verified email address (not disclosed).
    Email,
    /// Anyone holding the link.
    LinkOnly,
    /// A named user.
    User {
        /// The named user.
        user: UserRef,
    },
}

/// One offered grant.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InvitationGrant {
    /// Roles on the target domain.
    Domain {
        /// Role ids.
        role_ids: Vec<String>,
    },
    /// Roles on a project of the target domain.
    Project {
        /// Project id.
        project_id: String,
        /// Role ids.
        role_ids: Vec<String>,
    },
    /// Membership in a group of the target domain.
    Group {
        /// Group id.
        group_id: String,
    },
}

/// Invitation lifecycle state.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[serde(rename_all = "snake_case")]
pub enum InvitationState {
    /// Offered and not yet answered.
    Pending,
    /// Being accepted.
    Accepting,
    /// Accepted.
    Accepted,
    /// Declined by the invitee.
    Declined,
    /// Revoked.
    Revoked,
    /// Expired.
    Expired,
}

/// An invitation. Never carries the token.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct Invitation {
    /// The user who accepted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_by: Option<UserRef>,

    /// Creation time.
    pub created_at: DateTime<Utc>,

    /// Target domain.
    pub domain_id: String,

    /// Time the invitation reached its end state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended_at: Option<DateTime<Utc>>,

    /// Expiry.
    pub expires_at: DateTime<Utc>,

    /// Offered grants.
    pub grants: Vec<InvitationGrant>,

    /// Invitation id.
    pub id: String,

    /// The inviter.
    pub invited_by: UserRef,

    /// The intended invitee.
    pub invitee: Invitee,

    /// Lifecycle state.
    pub state: InvitationState,
}

/// Invitation creation payload. The target domain is the path parameter.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "validate", derive(Validate))]
pub struct InvitationCreate {
    /// Offered grants.
    #[cfg_attr(feature = "validate", validate(length(min = 1, max = 50)))]
    pub grants: Vec<InvitationGrant>,

    /// The intended invitee.
    pub invitee: InviteeCreate,

    /// Lifetime in seconds; defaults to 72 hours, at most 30 days.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifetime_secs: Option<i64>,

    /// Maximum age of the accepting login in seconds; defaults to 600.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_auth_age_secs: Option<i64>,
}

/// Invitation creation request.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "validate", derive(Validate))]
pub struct InvitationCreateRequest {
    /// The invitation to create.
    #[cfg_attr(feature = "validate", validate(nested))]
    pub invitation: InvitationCreate,
}

/// Single invitation response.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct InvitationResponse {
    /// The invitation.
    pub invitation: Invitation,
}

/// Creation response: the invitation and its token, shown once.
#[derive(Clone, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct InvitationCreatedResponse {
    /// The invitation.
    pub invitation: Invitation,

    /// The token. It is not retrievable again.
    pub token: String,
}

impl std::fmt::Debug for InvitationCreatedResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InvitationCreatedResponse")
            .field("invitation", &self.invitation)
            .field("token", &"<redacted>")
            .finish()
    }
}

/// Invitation list response.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct InvitationList {
    /// Invitations visible to the caller.
    pub invitations: Vec<Invitation>,

    /// Pagination links.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub links: Option<Vec<crate::Link>>,
}

/// Invitation list filters.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::IntoParams))]
pub struct InvitationListParameters {
    /// Restrict to one lifecycle state.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<InvitationState>,
}

/// Request to accept or decline an invitation. The token is the credential.
#[derive(Clone, Deserialize, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "validate", derive(Validate))]
pub struct InvitationAnswer {
    /// The invitation token.
    #[cfg_attr(feature = "validate", validate(length(min = 1, max = 256)))]
    pub token: String,
}

impl std::fmt::Debug for InvitationAnswer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InvitationAnswer")
            .field("token", &"<redacted>")
            .finish()
    }
}

/// Accept or decline request.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
#[cfg_attr(feature = "validate", derive(Validate))]
pub struct InvitationAnswerRequest {
    /// The answer.
    #[cfg_attr(feature = "validate", validate(nested))]
    pub invitation: InvitationAnswer,
}

/// What a token holder sees before logging in.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct InvitationPreview {
    /// Name of the target domain.
    pub domain_name: String,

    /// Expiry.
    pub expires_at: DateTime<Utc>,

    /// Names of the roles on offer.
    pub role_names: Vec<String>,
}

/// Preview response.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "openapi", derive(utoipa::ToSchema))]
pub struct InvitationPreviewResponse {
    /// The preview.
    pub invitation: InvitationPreview,
}
