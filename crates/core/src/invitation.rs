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
//! # Invitation provider (ADR 0046)
//!
//! A pending, revocable offer of role assignments on a domain to a person who
//! has not yet proven who they are.

pub mod backend;
pub mod error;
pub mod janitor;
mod provider_api;
pub mod service;

#[cfg(any(test, feature = "mock"))]
pub use crate::mocks::MockInvitationProvider;
pub use error::InvitationProviderError;
pub use provider_api::InvitationApi;
pub use service::InvitationService;
