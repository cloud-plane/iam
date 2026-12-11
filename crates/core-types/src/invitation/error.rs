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
//! # Invitation provider error

use thiserror::Error;

/// Invitation provider error.
#[derive(Error, Debug)]
#[non_exhaustive]
pub enum InvitationProviderError {
    /// Invitation not found.
    #[error("invitation {0} not found")]
    NotFound(String),

    /// Conflict (e.g. a concurrent update changed the record).
    #[error("conflict: {0}")]
    Conflict(String),

    /// The request is invalid.
    #[error("{0}")]
    Validation(String),

    /// The caller may not perform the operation.
    #[error("{0}")]
    Forbidden(String),

    /// Error from another provider (identity, assignment, resource, ...).
    #[error("{0}")]
    Provider(String),

    /// Raft storage is not available for the invitation provider.
    #[error("raft storage is not available in the invitation provider")]
    RaftNotAvailable,

    /// Raft storage error.
    #[error("raft storage error in the invitation provider: {source}")]
    RaftStoreError {
        /// The source of the error.
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
    },

    /// Record (de)serialization error.
    #[error("serialization error in the invitation provider: {0}")]
    Serialization(String),

    /// Unsupported driver.
    #[error("unsupported driver `{0}` for the invitation provider")]
    UnsupportedDriver(String),
}

impl InvitationProviderError {
    /// Wrap a raft storage error.
    pub fn raft<E>(source: E) -> Self
    where
        E: std::error::Error + Send + Sync + 'static,
    {
        Self::RaftStoreError {
            source: Box::new(source),
        }
    }
}
