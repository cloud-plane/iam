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
//! # Invitation resource (ADR 0046 §1)

use chrono::{DateTime, Duration, Utc};
use serde::{Deserialize, Serialize};

/// Default invitation lifetime (ADR 0046 §1).
pub const DEFAULT_LIFETIME_SECS: i64 = 72 * 3600;
/// Maximum invitation lifetime (ADR 0046 §1).
pub const MAX_LIFETIME_SECS: i64 = 30 * 24 * 3600;
/// Default maximum age of the accepting login (ADR 0046 §4).
pub const DEFAULT_MAX_AUTH_AGE_SECS: i64 = 600;
/// Maximum accepted value of the accepting login's maximum age (ADR 0046 §4).
pub const MAX_MAX_AUTH_AGE_SECS: i64 = 3600;

/// Principal reference: `(issuer, user_id)`.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct UserRef {
    /// Issuing authority; the local one in a single deployment.
    pub issuer: String,
    /// User id within the issuer.
    pub user_id: String,
}

/// Who the inviter intends the invitation for (ADR 0046 §3). A hint, never a
/// lookup result.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InviteeHint {
    /// Delivery address and optional match constraint. Stored only as the
    /// SHA-256 hex digest of the lowercased address, so the plaintext never
    /// appears in the record.
    Email {
        /// Hex SHA-256 of the lowercased address.
        email_hash: String,
    },
    /// Anybody who authenticates and redeems the link first.
    LinkOnly,
    /// A named user; only that user may accept.
    User {
        /// The named user.
        user: UserRef,
    },
}

/// One offered grant (ADR 0046 §5).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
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

/// Invitation lifecycle state (ADR 0046 §4).
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum InvitationState {
    /// Offered and not yet answered.
    Pending,
    /// Claimed by an accepting principal; grants are being written.
    Accepting,
    /// Grants written.
    Accepted,
    /// Declined by the invitee.
    Declined,
    /// Revoked by a manager or because the inviter lost authority.
    Revoked,
    /// `expires_at` passed while pending.
    Expired,
}

impl InvitationState {
    /// Whether the state is final (no transition leaves it).
    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Accepted | Self::Declined | Self::Revoked | Self::Expired
        )
    }

    /// Whether a transition from `self` to `next` is allowed.
    pub fn can_become(self, next: Self) -> bool {
        use InvitationState as S;
        matches!(
            (self, next),
            (S::Pending, S::Accepting)
                | (S::Pending, S::Declined)
                | (S::Pending, S::Revoked)
                | (S::Pending, S::Expired)
                | (S::Accepting, S::Accepted)
        )
    }
}

/// Outbox delivery state (ADR 0046 §8).
#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum DeliveryState {
    /// Nothing to deliver.
    #[default]
    None,
    /// Waiting for the notifier.
    Pending,
    /// Handed to the notifier.
    Sent,
    /// Delivery gave up.
    Failed,
}

/// An invitation.
///
/// Stored as a positional MessagePack array: append new fields at the end with
/// `#[serde(default)]`. The token itself is never part of the record, only its
/// SHA-256.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct Invitation {
    /// Invitation id (UUIDv4, simple form).
    pub id: String,
    /// Record version, incremented on every update.
    pub version: u64,
    /// Target domain.
    pub domain_id: String,
    /// The inviter.
    pub invited_by: UserRef,
    /// The intended invitee.
    pub invitee: InviteeHint,
    /// Offered grants.
    pub grants: Vec<InvitationGrant>,
    /// Lifecycle state.
    pub state: InvitationState,
    /// Creation time.
    pub created_at: DateTime<Utc>,
    /// Expiry.
    pub expires_at: DateTime<Utc>,
    /// Time the current terminal state was reached.
    pub ended_at: Option<DateTime<Utc>>,
    /// Maximum age of the accepting login, in seconds.
    pub max_auth_age_secs: i64,
    /// The accepting principal, set when the claim is taken.
    pub accepted_by: Option<UserRef>,
    /// Time the claim was taken.
    pub claimed_at: Option<DateTime<Utc>>,
    /// SHA-256 of the 256-bit random token.
    pub token_hash: [u8; 32],
    /// Outbox delivery state.
    #[serde(default)]
    pub delivery: DeliveryState,
}

impl Invitation {
    /// Whether the invitation is pending and past its expiry at `now`.
    pub fn is_expired(&self, now: DateTime<Utc>) -> bool {
        self.state == InvitationState::Pending && self.expires_at <= now
    }

    /// Whether the invitation can still be accepted at `now`.
    pub fn is_acceptable(&self, now: DateTime<Utc>) -> bool {
        self.state == InvitationState::Pending && self.expires_at > now
    }

    /// Move to `next`, bumping the version. `None` when the transition is not
    /// allowed.
    pub fn transition(self, next: InvitationState, now: DateTime<Utc>) -> Option<Self> {
        if !self.state.can_become(next) {
            return None;
        }
        Some(Self {
            version: self.version + 1,
            ended_at: if next.is_terminal() {
                Some(now)
            } else {
                self.ended_at
            },
            state: next,
            ..self
        })
    }

    /// Whether the retention window after the end state has passed.
    pub fn is_sweepable(&self, now: DateTime<Utc>, retention: Duration) -> bool {
        self.ended_at.is_some_and(|ended| ended + retention <= now)
    }
}

/// Input to create an invitation
/// (`POST /v4/domains/{domain_id}/invitations`).
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct InvitationCreate {
    /// Target domain.
    pub domain_id: String,
    /// The intended invitee; the email is hashed by the provider.
    pub invitee: InviteeCreate,
    /// Offered grants.
    pub grants: Vec<InvitationGrant>,
    /// Lifetime in seconds; defaults to [`DEFAULT_LIFETIME_SECS`], capped at
    /// [`MAX_LIFETIME_SECS`].
    pub lifetime_secs: Option<i64>,
    /// Maximum age of the accepting login in seconds.
    pub max_auth_age_secs: Option<i64>,
}

/// Invitee as supplied by the inviter. The plaintext email exists only in
/// this request type.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum InviteeCreate {
    /// Email hint.
    Email {
        /// The address.
        email: String,
    },
    /// Link-only invitation.
    LinkOnly,
    /// Named user.
    User {
        /// The named user.
        user: UserRef,
    },
}

/// Response to create: the stored record and the token, shown once.
#[derive(Clone, PartialEq, Eq)]
pub struct InvitationCreated {
    /// The stored record.
    pub invitation: Invitation,
    /// The plaintext token (44 random alphanumerics, over 256 bits).
    pub token: String,
}

impl std::fmt::Debug for InvitationCreated {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InvitationCreated")
            .field("invitation", &self.invitation)
            .field("token", &"<redacted>")
            .finish()
    }
}

/// What an unauthenticated token holder may see before logging in (ADR 0046
/// §2): enough to decide whether to continue, nothing about who else is
/// invited or who is a member.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InvitationPreview {
    /// Name of the target domain.
    pub domain_name: String,
    /// Names of every role on offer.
    pub role_names: Vec<String>,
    /// Expiry.
    pub expires_at: DateTime<Utc>,
}

/// Outcome of one janitor sweep (ADR 0046 §4, §9).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct InvitationSweepReport {
    /// Lapsed pending invitations moved to `expired`.
    pub expired: usize,
    /// Stuck `accepting` invitations rolled forward to `accepted`.
    pub completed: usize,
    /// Ended invitations deleted after the retention period.
    pub deleted: usize,
    /// Invitations a write failed for.
    pub errors: usize,
}

/// Filters for listing invitations. Every set filter must match.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct InvitationListParameters {
    /// Target domain.
    pub domain_id: Option<String>,
    /// Lifecycle state.
    pub state: Option<InvitationState>,
    /// Pagination.
    pub pagination: crate::ListPagination,
}

/// Hex SHA-256 digest of an email hint, lowercased and trimmed.
pub fn email_hint_hash(email: &str, sha256: impl Fn(&[u8]) -> [u8; 32]) -> String {
    let digest = sha256(email.trim().to_lowercase().as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn invitation() -> Invitation {
        let now = Utc::now();
        Invitation {
            id: "i".into(),
            version: 1,
            domain_id: "d".into(),
            invited_by: UserRef {
                issuer: "local".into(),
                user_id: "u".into(),
            },
            invitee: InviteeHint::LinkOnly,
            grants: vec![InvitationGrant::Domain {
                role_ids: vec!["r".into()],
            }],
            state: InvitationState::Pending,
            created_at: now,
            expires_at: now + Duration::hours(72),
            ended_at: None,
            max_auth_age_secs: DEFAULT_MAX_AUTH_AGE_SECS,
            accepted_by: None,
            claimed_at: None,
            token_hash: [0; 32],
            delivery: DeliveryState::None,
        }
    }

    #[test]
    fn test_transitions() {
        let now = Utc::now();
        let i = invitation();
        let accepting = i.clone().transition(InvitationState::Accepting, now);
        assert!(accepting.is_some());
        let Some(accepting) = accepting else { return };
        assert_eq!(accepting.version, 2);
        assert!(accepting.ended_at.is_none());
        let accepted = accepting.transition(InvitationState::Accepted, now);
        assert_eq!(
            accepted.as_ref().map(|a| a.state),
            Some(InvitationState::Accepted)
        );
        assert_eq!(accepted.and_then(|a| a.ended_at), Some(now));
        // Terminal states do not move; pending cannot jump to accepted.
        assert!(
            i.clone()
                .transition(InvitationState::Accepted, now)
                .is_none()
        );
        let revoked = i.transition(InvitationState::Revoked, now);
        assert!(revoked.is_some());
        assert!(
            revoked
                .and_then(|r| r.transition(InvitationState::Accepting, now))
                .is_none()
        );
    }

    #[test]
    fn test_expiry_and_acceptable() {
        let now = Utc::now();
        let mut i = invitation();
        assert!(i.is_acceptable(now));
        assert!(!i.is_expired(now));
        i.expires_at = now - Duration::seconds(1);
        assert!(!i.is_acceptable(now));
        assert!(i.is_expired(now));
    }

    #[test]
    fn test_sweepable_only_after_retention() {
        let now = Utc::now();
        let i = invitation();
        assert!(!i.is_sweepable(now, Duration::days(90)));
        let ended = i.transition(InvitationState::Revoked, now - Duration::days(91));
        assert!(ended.is_some_and(|e| e.is_sweepable(now, Duration::days(90))));
    }

    #[test]
    fn test_email_hint_hash_normalizes() {
        let fake = |b: &[u8]| {
            let mut out = [0u8; 32];
            for (i, v) in b.iter().enumerate() {
                out[i % 32] ^= *v;
            }
            out
        };
        assert_eq!(
            email_hint_hash(" A@B.C ", fake),
            email_hint_hash("a@b.c", fake)
        );
    }
}
