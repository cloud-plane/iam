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
//! Building a [`SecurityContext`] from authentication results.

use chrono::{DateTime, Utc};

use super::{SecurityContext, SecurityContextBuilder};
use crate::auth::{AuthenticationContext, AuthenticationError, AuthenticationResult};

impl SecurityContext {
    /// Appends audit IDs from an additional [`AuthenticationResult`].
    ///
    /// Used internally during multi-auth result aggregation to push the
    /// new result's own audit ID and any parent token audit IDs.
    fn extend_audit_ids_from_auth_result(&mut self, auth: &AuthenticationResult) {
        self.audit_ids.push(auth.audit_id.clone());
        if let AuthenticationContext::Token(token) = &auth.context {
            self.audit_ids.extend(token.audit_ids().last().cloned());
        }
    }

    /// Extends the authentication methods set from an additional context.
    fn extend_auth_methods<I>(&mut self, methods: I)
    where
        I: IntoIterator<Item = String>,
    {
        self.auth_methods.extend(methods);
    }

    /// Updates the expiration datetime, respecting the policy that the latest
    /// expiry wins.  Used during multi-auth result aggregation.
    ///
    /// # Arguments
    ///
    /// * `expires` - The candidate expiration datetime from an auth result. If
    ///   the context has no expiry yet, or this value expires later than or at
    ///   the same time as the current expiry, the context is updated.
    fn update_expires_at(&mut self, expires: DateTime<Utc>) {
        if self
            .expires_at
            .is_none_or(|global_expires| expires >= global_expires)
        {
            self.expires_at = Some(expires);
        }
    }
}

impl TryFrom<AuthenticationResult> for SecurityContext {
    type Error = AuthenticationError;
    /// Construct a single-method [`SecurityContext`] from a single
    /// [`AuthenticationResult`].
    ///
    /// Generates a fresh audit ID, propagates any token audit IDs from the
    /// parent token (when authenticated by token), and maps the
    /// authentication result's context and principal into the security
    /// context.
    fn try_from(value: AuthenticationResult) -> Result<Self, Self::Error> {
        // The result is owned: move its parts into the context instead of
        // copying them (the token and the principal carry the whole user).
        let AuthenticationResult {
            audit_id,
            context,
            expires_at,
            principal,
            authorization,
            token_restriction,
        } = value;

        let mut audit_ids = vec![audit_id];
        if let AuthenticationContext::Token(token) = &context {
            // Only the root of the parent chain is carried forward.
            audit_ids.extend(token.audit_ids().last().cloned());
        }
        let mut builder = SecurityContextBuilder::default()
            .audit_ids(audit_ids)
            .auth_methods(context.methods())
            .authentication_context(context)
            .principal(principal);
        if let Some(expires) = expires_at {
            builder = builder.expires_at(expires);
        }
        if let Some(token_restriction) = token_restriction {
            builder = builder.token_restriction(token_restriction);
        }
        if let Some(authz) = authorization {
            builder = builder.authorization(authz);
        }
        Ok(builder.build()?)
    }
}

impl TryFrom<Vec<AuthenticationResult>> for SecurityContext {
    type Error = AuthenticationError;
    /// Construct a [`SecurityContext`] from multiple [`AuthenticationResult`]'s
    /// (e.g., MFA).
    ///
    /// The first result provides the principal and primary authentication
    /// context. All subsequent results must share the same principal;
    /// otherwise [`AuthenticationError::AuthPrincipalMismatch`] is returned.
    /// Audit IDs and authentication methods are aggregated across all results.
    fn try_from(value: Vec<AuthenticationResult>) -> Result<Self, Self::Error> {
        let mut builder = SecurityContextBuilder::default();
        let mut audit_ids: Vec<String> = vec![];
        let mut auth_results = value.into_iter();

        if let Some(auth) = auth_results.next() {
            if let AuthenticationContext::Token(token) = &auth.context {
                audit_ids.extend(token.audit_ids().last().cloned());
            }
            audit_ids.insert(0, auth.audit_id);
            builder = builder
                .auth_methods(auth.context.methods())
                .authentication_context(auth.context)
                .principal(auth.principal);
            if let Some(expires) = auth.expires_at {
                builder = builder.expires_at(expires);
            }
            // TODO: process properly the token restrictions
            if let Some(token_restriction) = auth.token_restriction {
                builder = builder.token_restriction(token_restriction);
            }
            if let Some(authorization) = auth.authorization {
                builder = builder.authorization(authorization);
            }
        }
        builder = builder.audit_ids(audit_ids);
        let mut ctx = builder.build()?;
        for auth in auth_results {
            if auth.principal != *ctx.principal() {
                return Err(AuthenticationError::AuthnPrincipalMismatch);
            }
            ctx.extend_audit_ids_from_auth_result(&auth);

            if let Some(expires) = &auth.expires_at {
                ctx.update_expires_at(*expires);
            }
            ctx.extend_auth_methods(auth.context.methods());
            if ctx.authorization().is_none()
                && let Some(authz) = &auth.authorization
            {
                ctx.set_authorization(authz.clone());
            }
        }

        Ok(ctx)
    }
}
