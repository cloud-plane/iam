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
//! Domain member invitation API (ADR 0046).
//!
//! Mounted at `/v4/domains/{domain_id}/invitations`.
//!
//! OPA input structure for all invitation operations:
//! ```text
//! {
//!   "credentials": { ... },
//!   "target": { "invitation": <object-or-null> },
//!   "existing": { "invitation": <object-or-null> }
//! }
//! ```
//!
//! | Operation | `input.target.invitation`                     | `input.existing.invitation` |
//! |-----------|----------------------------------------------|-----------------------------|
//! | Create    | `domain_id`, `invitee_type`, `grants` (no address) | null                        |
//! | List      | `domain_id`, optional `state`                  | null                        |
//! | Show      | null                                         | current invitation          |
//! | Revoke    | null                                         | current invitation          |
//!
//! The invitee's email address and the token never reach policy input.

use utoipa::OpenApi;
use utoipa_axum::{router::OpenApiRouter, routes};

use openstack_keystone_api_types::v4::invitation::Invitation as ApiInvitation;
use openstack_keystone_core_types::invitation::Invitation;

use crate::keystone::ServiceState;

mod create;
mod delete;
mod list;
mod show;

/// OpenApi specification for the invitation API.
#[derive(OpenApi)]
#[openapi(
    tags(
        (name="invitation", description=r#"Domain member invitations (ADR 0046).

An invitation is a pending offer of role assignments on a domain. Accepting it
gives the accepting user, who keeps their own domain and identity, the offered
assignments. The token is returned once, at creation.
        "#),
    )
)]
pub struct ApiDoc;

pub(super) fn openapi_router() -> OpenApiRouter<ServiceState> {
    OpenApiRouter::new()
        .routes(routes!(list::list, create::create))
        .routes(routes!(show::show, delete::remove))
}

/// Policy `existing` input for invitation `id`: the invitation, or only its
/// coordinate when it does not exist, so the policy decides before a 404
/// tells whether the id exists.
pub(super) fn existing_input(
    domain_id: &str,
    id: &str,
    invitation: Option<&Invitation>,
) -> serde_json::Value {
    match invitation {
        Some(invitation) => {
            serde_json::json!({"invitation": ApiInvitation::from(invitation.clone())})
        }
        None => serde_json::json!({"invitation": {"id": id, "domain_id": domain_id}}),
    }
}

pub(super) fn not_found(id: &str) -> crate::api::error::KeystoneApiError {
    crate::api::error::KeystoneApiError::NotFound {
        resource: "invitation".into(),
        identifier: id.to_string(),
    }
}

#[cfg(test)]
pub(super) mod tests {
    use chrono::{Duration, Utc};

    use openstack_keystone_core_types::invitation::*;

    pub fn invitation(id: &str) -> Invitation {
        Invitation {
            id: id.into(),
            version: 1,
            domain_id: "d1".into(),
            invited_by: UserRef {
                issuer: "local".into(),
                user_id: "uid".into(),
            },
            invitee: InviteeHint::Email {
                email_hash: "deadbeef".into(),
            },
            grants: vec![InvitationGrant::Domain {
                role_ids: vec!["member".into()],
            }],
            state: InvitationState::Pending,
            created_at: Utc::now(),
            expires_at: Utc::now() + Duration::hours(72),
            ended_at: None,
            max_auth_age_secs: DEFAULT_MAX_AUTH_AGE_SECS,
            accepted_by: None,
            claimed_at: None,
            token_hash: [7; 32],
            delivery: DeliveryState::None,
        }
    }
}
