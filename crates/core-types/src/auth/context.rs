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
//! The security context of an operation.

use std::collections::HashSet;
use std::sync::Arc;

use chrono::{DateTime, Utc};
use derive_builder::Builder;
use openstack_keystone_config::Interface;

use crate::auth::{
    AuthenticationContext, AuthenticationError, AuthzInfo, IdentityInfo, PrincipalInfo, ScopeInfo,
};
use crate::error::BuilderError;
use crate::oauth2_client::Confirmation;
use crate::resource::DomainRef;
use crate::token::{FernetToken, TokenRestriction};

mod aggregate;
mod boundaries;
#[cfg(any(test, feature = "mock"))]
mod testing;
#[cfg(any(test, feature = "mock"))]
pub use testing::SecurityContextTestingBuilder;

/// Security Context of the operation.
///
/// Authentication and information bound to the operation.
#[derive(Builder, Clone, Debug, PartialEq)]
#[builder(build_fn(error = "BuilderError"))]
#[builder(private, pattern = "owned", setter(into, strip_option))]
pub struct SecurityContext {
    /// Audit IDs.
    #[builder(default)]
    audit_ids: Vec<String>,

    /// Authentication methods used to establish the context.
    #[builder(default)]
    auth_methods: HashSet<String>,

    /// Authentication context (how the authentication was performed).
    // TODO: It may be a Vec<AuthenticationContext> in the case of MFA
    authentication_context: AuthenticationContext,

    /// Authorization scope of the context. During the authentication request
    /// this information becomes available at the later phase.
    #[builder(default)]
    authorization: Option<AuthzInfo>,

    /// Sender constraint (`cnf`) of the token the context was built from
    /// (ADR 0043, ADR 0049). `Some` means the token is only usable by the
    /// holder of the proof key; every presentation of it must prove that key.
    /// It belongs to the presented token and is not inherited by a token
    /// issued from this context.
    #[builder(default)]
    confirmation: Option<Confirmation>,

    /// Request correlation ID for linking perimeter and provider audit events.
    ///
    /// Set by the API handler from the `x-openstack-request-id` header
    /// (always server-generated — see ADR 0023 §2.1). Defaults to `None`
    /// for contexts created outside an HTTP request (e.g. tests, CLI).
    #[builder(default)]
    correlation_id: Option<String>,

    /// Authentication expiration.
    #[builder(default)]
    expires_at: Option<DateTime<Utc>>,

    /// Interface the connection was established on.
    #[builder(default = "Interface::Public")]
    interface: Interface,

    /// Whether context is established for the admin.
    #[builder(default)]
    is_admin: bool,

    /// Client IP address the request was received from, for audit purposes.
    ///
    /// Set by the `Auth` extractor / auth handlers immediately after the
    /// context is constructed. This is the trusted-proxy/forwarding-header
    /// resolved effective client address (`resolve_client_ip_from_headers`,
    /// ADR 0022) -- NOT `public_ingress_peer_addr`'s raw TCP peer, which is
    /// the proxy's own address whenever Keystone sits behind one. Defaults
    /// to `None` for contexts created outside an HTTP request (e.g. tests,
    /// CLI).
    #[builder(default)]
    peer_addr: Option<String>,

    /// Identity information.
    principal: PrincipalInfo,

    /// The revocation state behind the token is out of date: the token was
    /// issued by another authority and the revocation stream from it has not
    /// been heard from within the bound. The policy of a sensitive action
    /// denies such a request (ADR 0045 section 9).
    #[builder(default)]
    revocation_stale: bool,

    /// Original token used for authentication.
    ///
    /// Shared with the [`AuthenticationContext`] the context was built from:
    /// the payload is not copied.
    #[builder(default)]
    token: Option<Arc<FernetToken>>,

    /// Authority that issued the token (its `iss` claim), `None` for a token
    /// of this authority. Revocation events of another authority match only
    /// the tokens it issued (ADR 0045 section 9).
    #[builder(default)]
    token_issuer: Option<String>,

    /// Token restriction.
    #[builder(default)]
    token_restriction: Option<TokenRestriction>,
}

impl SecurityContext {
    /// Returns the audit IDs associated with this security context.
    ///
    /// The returned slice always contains at least one element — the fresh
    /// audit ID generated when the context was constructed. When the context
    /// was authenticated by a parent token, the root audit ID of the parent's
    /// chain (its last element) follows the fresh one, as in the Python
    /// implementation (`[current, root]`). The chain therefore never grows
    /// beyond two entries, however many times a token is rescoped.
    #[must_use]
    pub fn audit_ids(&self) -> &[String] {
        &self.audit_ids
    }

    /// Returns the authentication methods used to establish this context.
    ///
    /// Each entry is a method name string such as `"password"`,
    /// `"token"`, `"oidc"`, or `"webauthn"`.  When multiple authentication
    /// methods were chained (MFA), the set contains all of them.
    #[must_use]
    pub fn auth_methods(&self) -> &HashSet<String> {
        &self.auth_methods
    }

    /// Returns the authentication context that produced this security context.
    ///
    /// The authentication context describes *how* the principal was verified
    /// — e.g., password, token, trust, OIDC federation, or application
    /// credential  .  The returned [`AuthenticationContext`] variant determines
    /// which scope transitions are permitted.
    #[must_use]
    pub fn authentication_context(&self) -> &AuthenticationContext {
        &self.authentication_context
    }

    /// Returns the authorization information, if a scope and roles have been
    /// bound.
    ///
    /// For unscoped authentication the authorization may still be present with
    /// `scope` set to [`ScopeInfo::Unscoped`] and `roles` set to `None`.
    /// For scoped tokens, `roles` carries the effective role assignments
    /// resolved from the assignment backend.
    #[must_use]
    pub fn authorization(&self) -> Option<&AuthzInfo> {
        self.authorization.as_ref()
    }

    /// The sender constraint of the token the context was built from.
    #[must_use]
    pub const fn confirmation(&self) -> Option<&Confirmation> {
        self.confirmation.as_ref()
    }

    /// Returns the request correlation ID, if set.
    ///
    /// Populated by the HTTP handler from the server-generated
    /// `x-openstack-request-id` value (ADR 0023 §2.1). Absent for
    /// contexts constructed outside an HTTP request.
    pub fn correlation_id(&self) -> Option<&str> {
        self.correlation_id.as_deref()
    }

    /// Returns the authentication expiration time, if set.
    ///
    /// A token or credential is expired when `expires_at < Utc::now()`.
    #[must_use]
    pub fn expires_at(&self) -> Option<DateTime<Utc>> {
        self.expires_at
    }

    /// Verifies that all required fields are populated before policy
    /// enforcement.
    ///
    /// This is the final gate that prevents an incomplete context from reaching
    /// an endpoint handler.  It performs two checks:
    ///
    /// 1. Calls [`SecurityContext::validate`] to verify principal integrity.
    /// 2. Ensures that if `authorization` is scoped (project, domain, system,
    ///    trust), `roles` is non-empty.  Unscoped authorization with `roles:
    ///    None` is considered valid.
    ///
    /// # Returns
    ///
    /// * `Ok(())` if the context is fully resolved.
    /// * `Err(AuthenticationError::SecurityContextNotResolved)` if
    ///   authorization is absent, or if a scoped authorization has no roles.
    #[must_use = "discarding the result allows incomplete contexts to pass through"]
    pub fn fully_resolved(&self) -> Result<(), AuthenticationError> {
        self.validate()?;
        let authz = self
            .authorization
            .as_ref()
            .ok_or(AuthenticationError::SecurityContextNotResolved)?;

        // The admin interface does not depend on role assignments.
        if !matches!(authz.scope, ScopeInfo::Unscoped)
            && !self.is_admin
            && authz.effective_roles().is_none_or(<[_]>::is_empty)
        {
            return Err(AuthenticationError::SecurityContextNotResolved);
        }

        Ok(())
    }

    /// Returns information whether the user is considered an admin.
    ///
    /// # Returns
    ///
    /// A boolean set to true when the authenticated Principal is an admin.
    pub fn is_admin(&self) -> bool {
        self.is_admin
    }

    /// Returns `true` if the session has expired.
    ///
    /// A session is expired when `expires_at < Utc::now()`.  When no expiry
    /// was set, the session is considered valid.
    ///
    /// # Returns
    ///
    /// * `true` if the session has expired.
    /// * `false` if the session is still valid or has no expiry.
    #[must_use]
    pub fn is_expired(&self) -> bool {
        self.expires_at.is_some_and(|expiry| expiry < Utc::now())
    }

    /// Returns the client IP address the request was received from, if set.
    pub fn peer_addr(&self) -> Option<&str> {
        self.peer_addr.as_deref()
    }

    /// Populates the user's domain on the principal's identity.
    ///
    /// This is a write-once operation: if `user_domain` is already `Some`, the
    /// call is a no-op.  The domain is fetched from the resource provider
    /// and written here before `validate()` runs, because domain enabled-ness
    /// is a validation requirement.
    ///
    /// # Arguments
    ///
    /// * `domain` - The [`Domain`] object resolved from the database for the
    ///   user's domain ID.
    pub fn populate_user_domain(&mut self, domain: DomainRef) {
        if let IdentityInfo::User(ref mut user_info) = self.principal.identity
            && user_info.user_domain.is_none()
        {
            user_info.user_domain = Some(domain);
        }
    }

    /// Returns the identity of the authenticated principal.
    ///
    /// The principal carries the user ID, domain ID, and identity type
    /// (`UserIdentityInfo` for traditional users, `PrincipalIdentityInfo` for
    /// workload identities such as SPIFFE or Kubernetes service accounts).
    #[must_use]
    pub fn principal(&self) -> &PrincipalInfo {
        &self.principal
    }

    /// Whether the revocation state behind the token is stale.
    #[must_use]
    pub const fn revocation_stale(&self) -> bool {
        self.revocation_stale
    }

    /// Sets the authorization information with scope and pre-populated roles.
    ///
    /// Replaces whatever authorization was previously bound, including the
    /// scope.  This is intended for test fixtures where roles are known ahead
    /// of time; production paths use
    /// [`SecurityContext::set_authorization_scope`] (which validates
    /// boundaries) followed by `set_effective_roles`.
    ///
    /// # Arguments
    ///
    /// * `authz` - An [`AuthzInfo`] containing the target scope and
    ///   (optionally) resolved roles.
    pub fn set_authorization(&mut self, authz: AuthzInfo) {
        self.authorization = Some(authz);
    }

    /// Record the sender constraint of the verified token.
    pub fn set_confirmation(&mut self, confirmation: Option<Confirmation>) {
        self.confirmation = confirmation;
    }

    /// Attach a correlation ID to this context.
    ///
    /// Called by the auth handler immediately after the VSC is constructed.
    pub fn set_correlation_id(&mut self, id: impl Into<String>) {
        self.correlation_id = Some(id.into());
    }

    /// Sets the effective roles on the authorization scope.
    ///
    /// Overwrites any existing role list with the newly resolved assignments.
    /// If no authorization scope is bound on this context, the call is a no-op.
    ///
    /// # Arguments
    ///
    /// * `roles` - The complete list of effective [`RoleRef`]s resolved from
    ///   the assignment backend for the principal on the bound scope.
    pub fn set_effective_roles(&mut self, roles: Vec<crate::role::RoleRef>) {
        if let Some(authz) = self.authorization.as_mut() {
            authz.set_roles(roles);
        }
    }

    /// Set the context to represent the administrative user.
    pub fn set_is_admin(&mut self) {
        self.is_admin = true;
    }

    /// Attach the client peer address to this context.
    ///
    /// Called by the `Auth` extractor / auth handlers immediately after the
    /// context is constructed.
    pub fn set_peer_addr(&mut self, addr: impl Into<String>) {
        self.peer_addr = Some(addr.into());
    }

    /// Marks the revocation state behind the token as stale or fresh.
    pub fn set_revocation_stale(&mut self, stale: bool) {
        self.revocation_stale = stale;
    }

    /// Sets the `FernetToken` on this context.
    ///
    /// Populates the `token` field that was absent during initial
    /// `SecurityContext` construction (e.g., for password-authenticated
    /// sessions).  Once set, the token can be queried via
    /// [`SecurityContext::token`].
    ///
    /// # Arguments
    ///
    /// * `token` - The freshly minted [`FernetToken`] for the session.
    pub fn set_token(&mut self, token: impl Into<Arc<FernetToken>>) {
        self.token = Some(token.into());
    }

    /// Records the foreign authority that issued the token.
    pub fn set_token_issuer(&mut self, issuer: Option<String>) {
        self.token_issuer = issuer;
    }

    /// Sets the token restriction on this context.
    ///
    /// Attaches a [`TokenRestriction`] that was resolved from the database.
    /// The restriction limits which scopes are reachable and may narrow the
    /// effective role set.
    ///
    /// # Arguments
    ///
    /// * `tr` - The [`TokenRestriction`] resolved for the requested restriction
    ///   ID.
    pub fn set_token_restriction(&mut self, tr: TokenRestriction) {
        self.token_restriction = Some(tr);
    }

    /// Returns the `FernetToken` for this context, if one was set.
    ///
    /// For password-authenticated contexts the token is not populated until
    /// the token service creates it.  For token-authenticated contexts it is
    /// set during construction.
    #[must_use]
    pub fn token(&self) -> Option<&FernetToken> {
        self.token.as_deref()
    }

    /// The authority that issued the token, `None` for this authority.
    #[must_use]
    pub fn token_issuer(&self) -> Option<&str> {
        self.token_issuer.as_deref()
    }

    /// Returns the token restriction, if one was applied during authentication.
    ///
    /// A token restriction narrows the roles and/or project scope compared to
    /// the parent token.  When a restriction is present the context can only
    /// produce a restricted (sub-scoped) token.
    #[must_use]
    pub fn token_restriction(&self) -> Option<&TokenRestriction> {
        self.token_restriction.as_ref()
    }

    /// Validate the authentication information:
    ///
    /// - User attribute must be set and enabled
    /// - User object id must match user_id
    /// - When authenticated with AppCred, the principal must match the bound
    ///   user
    /// - When authenticated with Trust, the principal must match the trustee
    ///   user_id
    ///
    /// # Returns
    ///
    /// * `Ok(())` if the context is valid.
    /// * `Err(AuthenticationError)` if validation fails.
    ///
    /// # Errors
    ///
    /// - [`AuthenticationError::AuthzPrincipalMismatch`] if the authentication
    ///   context is bound to a different user than the principal.
    #[must_use = "SecurityContext must be always validated"]
    pub fn validate(&self) -> Result<(), AuthenticationError> {
        self.principal.validate()?;
        match &self.authentication_context {
            // Trust and ApplicationCredential are bounded objects that carry
            // their own user_id. If it differs from the principal's user_id,
            // the context is misconstructed or malicious. Other authentication
            // methods derive the principal directly at authentication time and
            // do not have a separate bounded object restriction, so no check is
            // needed.
            AuthenticationContext::ApplicationCredential {
                application_credential,
                ..
            } if application_credential.user_id != self.principal.get_user_id() => {
                return Err(AuthenticationError::AuthzPrincipalMismatch);
            }
            AuthenticationContext::Trust { trust, .. }
                if trust.trustee_user_id != self.principal.get_user_id() =>
            {
                return Err(AuthenticationError::AuthzPrincipalMismatch);
            }
            // A service grant acts for its grantor, who must be a user.
            AuthenticationContext::ServiceGrant { grant, .. }
                if !matches!(self.principal.identity, IdentityInfo::User(_))
                    || grant.grantor_user_id != self.principal.get_user_id() =>
            {
                return Err(AuthenticationError::AuthzPrincipalMismatch);
            }
            // A service acting as itself is a workload, never a user.
            AuthenticationContext::ServiceClient { .. }
                if !matches!(self.principal.identity, IdentityInfo::Principal(_)) =>
            {
                return Err(AuthenticationError::AuthzPrincipalMismatch);
            }
            // A user's own access token is about a user.
            AuthenticationContext::OAuth2AccessToken { .. }
                if !matches!(self.principal.identity, IdentityInfo::User(_)) =>
            {
                return Err(AuthenticationError::AuthzPrincipalMismatch);
            }
            // An on-behalf-of chain acts for the user who handed over the
            // token.
            AuthenticationContext::OnBehalfOf { .. }
                if !matches!(self.principal.identity, IdentityInfo::User(_)) =>
            {
                return Err(AuthenticationError::AuthzPrincipalMismatch);
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use chrono::Duration;

    use super::*;
    use crate::auth::AuthenticationResultBuilder;
    use crate::auth::tests::make_principal;

    #[test]
    fn test_is_expired_set_after_build() {
        let ctx = SecurityContext::try_from(
            AuthenticationResultBuilder::default()
                .context(AuthenticationContext::Password)
                .principal(make_principal("uid"))
                .build()
                .unwrap(),
        )
        .unwrap();
        let mut ctx = ctx;
        ctx.expires_at = Some(Utc::now() - Duration::hours(1));
        assert!(ctx.is_expired());
    }
}
