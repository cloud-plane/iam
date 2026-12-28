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
//! Test-only construction of a [`SecurityContext`].

use std::sync::Arc;

use chrono::{DateTime, Utc};
use openstack_keystone_config::Interface;

use super::SecurityContext;
use crate::auth::{AuthenticationContext, AuthzInfo, PrincipalInfo};
use crate::token::{FernetToken, TokenRestriction};

/// Builder for constructing [`SecurityContext`] in test code.
///
/// Provides named setters for the fields that are private on the real
/// struct, so test fixtures are self-documenting and compile-only under
/// `#[cfg(any(test, feature = "mock"))]`.
#[cfg(any(test, feature = "mock"))]
#[derive(Default)]
pub struct SecurityContextTestingBuilder {
    authentication_context: Option<AuthenticationContext>,
    authorization: Option<AuthzInfo>,
    expires_at: Option<DateTime<Utc>>,
    principal: Option<PrincipalInfo>,
    token: Option<FernetToken>,
    token_restriction: Option<TokenRestriction>,
}

#[cfg(any(test, feature = "mock"))]
impl SecurityContextTestingBuilder {
    #[must_use]
    pub fn authentication_context(mut self, ctx: AuthenticationContext) -> Self {
        self.authentication_context = Some(ctx);
        self
    }

    #[must_use]
    pub fn authorization(mut self, authz: AuthzInfo) -> Self {
        self.authorization = Some(authz);
        self
    }

    #[allow(clippy::expect_used)]
    pub fn build(self) -> SecurityContext {
        let authentication_context = self
            .authentication_context
            .expect("SecurityContextTestingBuilder: authentication_context is required");
        SecurityContext {
            audit_ids: vec![],
            authentication_context: authentication_context.clone(),
            auth_methods: authentication_context.methods(),
            principal: self
                .principal
                .expect("SecurityContextTestingBuilder: principal is required"),
            authorization: self.authorization,
            expires_at: self.expires_at,
            is_admin: false,
            interface: Interface::Public,
            token_restriction: self.token_restriction,
            token: self.token.map(Arc::new),
            confirmation: None,
            revocation_stale: false,
            token_issuer: None,
            correlation_id: None,
            peer_addr: None,
        }
    }

    #[must_use]
    pub fn expires_at(mut self, expires_at: DateTime<Utc>) -> Self {
        self.expires_at = Some(expires_at);
        self
    }

    #[must_use]
    pub fn principal(mut self, principal: PrincipalInfo) -> Self {
        self.principal = Some(principal);
        self
    }

    #[must_use]
    pub fn token(mut self, token: FernetToken) -> Self {
        self.token = Some(token);
        self
    }

    #[must_use]
    pub fn token_restriction(mut self, tr: TokenRestriction) -> Self {
        self.token_restriction = Some(tr);
        self
    }
}

impl SecurityContext {
    /// Construct a [`SecurityContext`] for testing and mocks via a builder.
    ///
    /// Bypasses builder constraints to set private fields (`token`,
    /// `authorization`, `expires_at`, `token_restriction`) that are
    /// normally populated by the validation pipeline.  The returned
    /// [`SecurityContextTestingBuilder`] has named setters for each field;
    /// `authentication_context` and `principal` are required.
    ///
    /// # Returns
    ///
    /// A [`SecurityContextTestingBuilder`] pre-populated with defaults.  Call
    /// `.build()` to obtain a fully constructed [`SecurityContext`].
    #[cfg(any(test, feature = "mock"))]
    #[must_use]
    pub fn test_build() -> SecurityContextTestingBuilder {
        SecurityContextTestingBuilder::default()
    }
}
