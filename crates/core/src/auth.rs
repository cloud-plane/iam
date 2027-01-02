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
use std::ops::Deref;

use chrono::Utc;
use openstack_keystone_core_types::resource::ResourceProviderError;
use openstack_keystone_core_types::token::FernetToken;
use tracing::{debug, warn};

use crate::keystone::ServiceState;

mod execution_context;
pub mod request_target;
mod roles;
mod validate;

pub use execution_context::*;
pub use openstack_keystone_core_types::auth::*;
use roles::calculate_effective_roles;

/// Conversion trait that forces the caller to provide context information when
/// converting a provider error into [`AuthenticationError::Provider`]. Similar
/// to [`crate::error::DbContextExt`] but for authentication validation errors.
pub trait IntoAuthContext<T> {
    /// Converts the result error into `AuthenticationError::Provider` with the
    /// given context label.
    ///
    /// # Parameters
    /// - `ctx`: The context message to add to the error.
    ///
    /// # Returns
    /// - `Result<T, AuthenticationError>` - The original result or a wrapped
    ///   `AuthenticationError::Provider`.
    fn auth_context(self, ctx: impl Into<String>) -> Result<T, AuthenticationError>;
}

impl<T, E: std::error::Error + Send + Sync + 'static> IntoAuthContext<T> for Result<T, E> {
    fn auth_context(self, ctx: impl Into<String>) -> Result<T, AuthenticationError> {
        self.map_err(|e| AuthenticationError::Provider {
            source: Box::new(e),
            context: Some(ctx.into()),
        })
    }
}

// Validated security context.
//
// Prevent use of unvalidated context
#[derive(Clone, Debug)]
pub struct ValidatedSecurityContext(SecurityContext);

impl ValidatedSecurityContext {
    /// Returns the request correlation ID, falling back to `"unknown"`.
    ///
    /// Used by `audited_op!` to stamp the compensating local log when the
    /// post-audit critical channel is full.
    pub fn correlation_id(&self) -> &str {
        self.0.correlation_id().unwrap_or("unknown")
    }

    /// The validated security context.
    #[must_use]
    pub fn inner(&self) -> &SecurityContext {
        &self.0
    }

    /// Validate the SecurityContext for the given scope, resolving effective
    /// roles and returning a locked context.
    ///
    /// When a scope is requested that differs from any scope already set on
    /// the context, [`SecurityContext::validate_scope_boundaries`] is
    /// enforced to guard the override. When it is unset, it is always
    /// enforced via [`SecurityContext::set_authorization_scope`] (every
    /// fresh scope assignment is validated; see I5 in
    /// `doc/src/contributor/security-model.md` -- there is no "first scope
    /// is trusted" carve-out).
    ///
    /// Re-presenting an *already-validated* token with its stored scope
    /// unchanged (e.g. token/trust re-authentication, which reconstructs
    /// `authorization` directly from the decoded Fernet token via
    /// `SecurityContext::set_authorization` rather than through this
    /// constructor) intentionally skips re-validation here: the scope was
    /// checked once at issuance, and a Fernet token is authenticated
    /// encryption, so the stored scope cannot have been tampered with
    /// between issuance and reuse. This is *not* the same case as a caller
    /// pre-setting an arbitrary, never-validated scope and then requesting
    /// that exact scope to dodge the gate -- every `authorization`-setting
    /// path in this codebase either runs through `set_authorization_scope`
    /// (validated) or reconstructs a value that was already validated when
    /// its token was minted. Scope-setting, validation, and role resolution
    /// happen as a single atomic step.
    #[tracing::instrument(name = "auth.new_for_scope", level = "debug", skip(state), err(Debug))]
    pub async fn new_for_scope(
        ctx: SecurityContext,
        scope: ScopeInfo,
        state: &ServiceState,
    ) -> Result<Self, AuthenticationError> {
        Self::new_for_scope_inner(ctx, Some(scope), state).await
    }

    async fn new_for_scope_inner(
        mut ctx: SecurityContext,
        mut requested: Option<ScopeInfo>,
        state: &ServiceState,
    ) -> Result<Self, AuthenticationError> {
        // A system principal asking for no scope means system scope.
        if matches!(
            ctx.authentication_context(),
            AuthenticationContext::Mapping(mc) if mc.is_system
        ) && matches!(requested, Some(ScopeInfo::Unscoped))
        {
            requested = Some(ScopeInfo::System("all".into()));
        }

        if let Some(existing_authz) = ctx.authorization() {
            // A stored-scope context requests exactly what it carries, so
            // nothing to compare or bound-check.
            if let Some(scope) = &requested
                && existing_authz.scope != *scope
            {
                // Bound-checks the override and drops roles of another target.
                ctx.set_authorization_scope(scope.clone())?;
            }
        } else {
            let scope = requested
                .take()
                .ok_or(AuthenticationError::SecurityContextNotResolved)?;
            ctx.set_authorization_scope(scope.clone())?;
            requested = Some(scope);
        }
        // `requested` is passed on to the `mapping` hydration — the only place
        // an owned scope is needed; every other path validates and resolves
        // roles against the scope carried in the context.

        // Populate user_domain before validation, since validate() requires it
        if let IdentityInfo::User(user_info) = &ctx.principal().identity
            && user_info.user_domain.is_none()
            && let Some(domain_id) = user_info
                .user
                .as_ref()
                .map(|u| &u.domain_id)
                .or_else(|| user_info.user_core.as_ref().map(|c| &c.domain_id))
        {
            let user_domain = state
                .provider
                .get_resource_provider()
                .get_domain_ref(&ExecutionContext::internal(state), domain_id)
                .await
                .auth_context("fetching user domain")?
                .ok_or(ResourceProviderError::DomainNotFound(domain_id.clone()))
                .auth_context("fetching user domain")?;
            ctx.populate_user_domain(user_domain);
        }
        ctx.validate()?;
        let now = Utc::now();
        if ctx.expires_at().is_some_and(|expiry| expiry < now) {
            return Err(AuthenticationError::AuthTokenExpired);
        }
        // Not all of the checks can be done synchronously inside the
        // SecurityContext. Do whatever else is required.
        validate::validate_authentication(state, &mut ctx, requested, now).await?;
        // TODO: Evaluate whether token revocation check should be done here -
        // it is a part of the authentication validation
        // Populate roles before locking
        if let Some(authz) = ctx.authorization() {
            let role_vec = calculate_effective_roles(state, &ctx, &authz.scope).await?;
            debug!(
                scope = ?authz.scope,
                role_count = role_vec.len(),
                "calculated effective_roles"
            );
            ctx.set_effective_roles(role_vec);
        }

        if let Some(authz) = ctx.authorization()
            && !matches!(authz.scope, ScopeInfo::Unscoped)
            && authz.effective_roles().is_none_or(|r| r.is_empty())
            && !ctx.is_admin()
        {
            let virtual_user_id = match ctx.authentication_context() {
                AuthenticationContext::Mapping(mc) => Some(mc.virtual_user_id.as_str()),
                _ => None,
            };
            warn!(
                virtual_user_id,
                scope = ?authz.scope,
                "ActorHasNoRolesOnTarget — returning 401"
            );
            return Err(AuthenticationError::ActorHasNoRolesOnTarget);
        }
        Ok(ValidatedSecurityContext(ctx))
    }

    /// Validate a context that already carries the requested scope in its
    /// `authorization` (token re-validation, and issuance right after
    /// `set_authorization_scope`).
    ///
    /// The scope is read from the context instead of being cloned out by
    /// the caller and passed back in, so token re-validation pays no scope
    /// copy at all.
    #[tracing::instrument(
        name = "auth.new_for_scope_stored",
        level = "debug",
        skip(state),
        err(Debug)
    )]
    pub(crate) async fn new_for_scope_stored(
        ctx: SecurityContext,
        state: &ServiceState,
    ) -> Result<Self, AuthenticationError> {
        if ctx.authorization().is_none() {
            return Err(AuthenticationError::SecurityContextNotResolved);
        }
        Self::new_for_scope_inner(ctx, None, state).await
    }

    /// Attach the client peer address to this context.
    ///
    /// Called by the `Auth` extractor immediately after the VSC is
    /// constructed, and by the login handler after building the pre-scope
    /// context. `Deref` only exposes read access to the inner
    /// `SecurityContext`, so this delegate is needed wherever only a
    /// [`ValidatedSecurityContext`] (not the raw `SecurityContext`) is in
    /// hand.
    pub fn set_peer_addr(&mut self, addr: impl Into<String>) {
        self.0.set_peer_addr(addr);
    }

    /// Construct without validation. ONLY for tests and mocks.
    #[cfg(any(test, feature = "mock"))]
    pub fn test_new(ctx: SecurityContext) -> Self {
        ValidatedSecurityContext(ctx)
    }

    /// Returns the token associated with the security context.
    ///
    /// The token is guaranteed to be present for any validated context that
    /// was produced by token-based authentication flows (`issue_token_context`
    /// or `authorize_by_token`). If `None`, it indicates a programming error
    /// where a token was expected but a password-auth or similar context was
    /// passed to a token handler.
    #[must_use = "FernetToken must be read from the context"]
    pub fn token(&self) -> Result<&FernetToken, AuthenticationError> {
        self.0.token().ok_or(AuthenticationError::TokenNotInContext)
    }
}

impl Deref for ValidatedSecurityContext {
    type Target = SecurityContext;
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

#[cfg(test)]
mod tests;
