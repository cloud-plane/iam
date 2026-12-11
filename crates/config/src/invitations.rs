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
//! # Invitation configuration (ADR 0046)
use serde::Deserialize;

use crate::pagination::ListLimitConfig;

/// `[invitations]`: domain member invitations (ADR 0046 §9).
#[derive(Debug, Deserialize, Clone)]
pub struct InvitationsProvider {
    /// Master switch. Invitations are disabled until an operator enables them.
    #[serde(default)]
    pub enabled: bool,

    /// Cap on pending invitations per target domain.
    #[serde(default = "default_max_pending_per_domain")]
    pub max_pending_per_domain: u64,

    /// Seconds an invitation stays visible after reaching an end state,
    /// before the retention sweep removes it.
    #[serde(default = "default_retention")]
    pub retention: u64,

    /// Seconds between two runs of the invitation janitor.
    #[serde(default = "default_janitor_interval")]
    pub janitor_interval: u64,

    /// Seconds an `accepting` invitation may sit before the janitor rolls it
    /// forward (ADR 0046 §4).
    #[serde(default = "default_accepting_timeout")]
    pub accepting_timeout: u64,

    /// `GET /v4/domains/{domain_id}/invitations` pagination limits.
    #[serde(default)]
    pub list_limit: ListLimitConfig,
}

fn default_max_pending_per_domain() -> u64 {
    1_000
}

fn default_janitor_interval() -> u64 {
    3600
}

fn default_accepting_timeout() -> u64 {
    300
}

fn default_retention() -> u64 {
    90 * 24 * 3600
}

impl Default for InvitationsProvider {
    fn default() -> Self {
        Self {
            enabled: false,
            max_pending_per_domain: default_max_pending_per_domain(),
            retention: default_retention(),
            janitor_interval: default_janitor_interval(),
            accepting_timeout: default_accepting_timeout(),
            list_limit: ListLimitConfig::default(),
        }
    }
}
