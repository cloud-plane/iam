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
//! # Operator approval of admin interface requests (ADR 0050)
use std::fmt;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};

/// Path of the endpoint that issues a challenge.
pub const CHALLENGES_PATH: &str = "/v4/operator_approval/challenges";
/// Path of the endpoint that exchanges a signed challenge for an approval.
pub const APPROVALS_PATH: &str = "/v4/operator_approval/approvals";
/// Request header carrying the approval ID.
pub const APPROVAL_HEADER: &str = "x-keystone-operator-approval";
/// SSH signature namespace (`ssh-keygen -Y sign -n`).
pub const SIGNATURE_NAMESPACE: &str = "iam-root";

/// A named set of routes that one approval may cover for a short time.
///
/// No scope covers `DELETE` or a privileged action; those are approved one
/// request at a time.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ApprovalScope {
    /// `keystone-manage bootstrap`. Equivalent to system admin.
    Bootstrap,
    /// Service and endpoint management.
    Catalog,
    /// Mapping ruleset management.
    Mapping,
    /// OAuth2 client, session and signing key management.
    Oauth2,
}

impl fmt::Display for ApprovalScope {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Bootstrap => "bootstrap",
            Self::Catalog => "catalog",
            Self::Mapping => "mapping",
            Self::Oauth2 => "oauth2",
        })
    }
}

/// What the operator is asked to approve.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum ApprovalIntent {
    /// Any number of requests within a scope until the approval expires.
    Session {
        /// Covered routes.
        scope: ApprovalScope,
    },
    /// Exactly one request.
    Request {
        /// HTTP method, upper case.
        method: String,
        /// Path and query as sent.
        path: String,
        /// Lower case hex SHA-256 of the request body.
        body_sha256: String,
    },
}

/// Request of a new challenge.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ChallengeRequest {
    /// What to approve.
    pub intent: ApprovalIntent,
}

/// A challenge to be signed.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ChallengeResponse {
    /// Identifier to submit the signature with.
    pub challenge_id: String,
    /// The single line to sign, without the trailing newline.
    pub challenge: String,
    /// When the challenge stops being accepted.
    pub expires_at: DateTime<Utc>,
}

/// A signed challenge.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ApprovalRequest {
    /// From [`ChallengeResponse::challenge_id`].
    pub challenge_id: String,
    /// Armored SSH signature (`-----BEGIN SSH SIGNATURE-----`).
    pub signature: String,
}

/// A granted approval.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ApprovalResponse {
    /// Value of the [`APPROVAL_HEADER`] header.
    pub approval_id: String,
    /// Name of the operator whose key signed.
    pub operator: String,
    /// When the approval expires.
    pub expires_at: DateTime<Utc>,
}
