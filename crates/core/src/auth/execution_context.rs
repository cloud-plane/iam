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
//! Service state bundled with the optional caller context.

use std::ops::Deref;

use openstack_keystone_core_types::freshness::Freshness;

use crate::auth::{ScopeInfo, ValidatedSecurityContext};
use crate::keystone::ServiceState;

/// ExecutionContext bundles service state and optional security context.
///
/// Passed to all provider methods instead of separate `state` and `ctx`
/// parameters. For authenticated HTTP requests, constructed with
/// `from_auth(state, user_auth)`. For internal auth-flow code (e.g.
/// fernet token validation) where no security context exists yet,
/// constructed with `internal(state)`.
///
/// This eliminates the need for `stub()` patterns and makes the distinction
/// between authenticated and internal calls explicit.
#[derive(Clone)]
pub struct ExecutionContext<'a> {
    /// Optional validated security context from the authenticated request.
    /// `None` when called from internal code paths that have no auth context
    /// yet (e.g., token validation, internal provider delegation).
    ctx: Option<&'a ValidatedSecurityContext>,

    /// How stale the data read through this context may be. Providers hand it
    /// to the drivers, which serve cached projections only when it permits.
    freshness: Freshness,

    /// The current service state, providing access to providers, configuration,
    /// and other shared resources.
    state: &'a ServiceState,
}

impl<'a> ExecutionContext<'a> {
    /// The security context, if available.
    #[must_use]
    pub fn ctx(&self) -> Option<&ValidatedSecurityContext> {
        self.ctx
    }

    /// The read tolerance of this context. Linearizable unless a caller
    /// stated otherwise.
    #[must_use]
    pub fn freshness(&self) -> Freshness {
        self.freshness
    }

    /// Construct from an authenticated request context.
    #[must_use]
    pub fn from_auth(state: &'a ServiceState, ctx: &'a ValidatedSecurityContext) -> Self {
        Self {
            state,
            ctx: Some(ctx),
            freshness: Freshness::Linearizable,
        }
    }

    /// Returns whether a security context is present (i.e., not an internal
    /// call).
    #[must_use]
    pub fn has_auth(&self) -> bool {
        self.ctx.is_some()
    }

    /// Construct for internal calls where no security context exists yet
    /// (e.g. token validation, trust chain resolution).
    #[must_use]
    pub fn internal(state: &'a ServiceState) -> Self {
        Self {
            state,
            ctx: None,
            freshness: Freshness::Linearizable,
        }
    }

    /// The service state.
    #[must_use]
    pub fn state(&self) -> &ServiceState {
        self.state
    }

    /// Apply a tolerance requested by a client: it can only make the reads
    /// stricter than the endpoint policy allows, never looser.
    #[must_use]
    pub fn tighten_freshness(mut self, requested: Freshness) -> Self {
        self.freshness = self.freshness.tighten(requested);
        self
    }

    /// The same context with the read tolerance set by the code owning the
    /// endpoint policy (e.g. token validation).
    ///
    /// Everything reading through the context starts as
    /// [`Freshness::Linearizable`]; only the endpoint owner relaxes it. A
    /// tolerance coming from a request must go through
    /// [`Self::tighten_freshness`] instead.
    #[must_use]
    pub fn with_freshness(mut self, freshness: Freshness) -> Self {
        self.freshness = freshness;
        self
    }
}

impl<'a> Deref for ExecutionContext<'a> {
    type Target = ServiceState;

    fn deref(&self) -> &Self::Target {
        self.state
    }
}

/// Extracts the domain ID the caller's token is scoped to, if any.
///
/// Used to default a resource's `domain_id` when the create request omits
/// it, matching python-keystone's behavior of inferring the domain from the
/// token scope rather than requiring it explicitly on every create call.
#[must_use]
pub fn scope_domain_id(ctx: &ExecutionContext<'_>) -> Option<String> {
    let scope = &ctx.ctx()?.authorization()?.scope;
    match scope {
        ScopeInfo::Domain(domain) => Some(domain.id.clone()),
        ScopeInfo::Project { project_domain, .. } => Some(project_domain.id.clone()),
        _ => None,
    }
}

#[cfg(test)]
mod tests;
