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
//! Which scopes an authentication method may reach.

use super::SecurityContext;
use crate::auth::{AuthenticationContext, AuthenticationError, AuthzInfo, ScopeInfo};

impl SecurityContext {
    /// Set the authorization scope, validating that it is permissible for this
    /// context.
    ///
    /// This enforces [`SecurityContext::validate_scope_boundaries`] before
    /// allowing the scope to be assigned, guaranteeing the invariant that a
    /// [`SecurityContext`]'s authorization is always consistent with its
    /// authentication context.  Roles already bound are kept only if `scope`
    /// names the same target; otherwise the resulting `AuthzInfo` has
    /// `roles: None` and they are populated later by
    /// [`SecurityContext::set_effective_roles`].
    ///
    /// # Arguments
    ///
    /// * `scope` - The target [`ScopeInfo`] (domain, project, system, trust, or
    ///   unscoped) to bind on this context.
    ///
    /// # Returns
    ///
    /// * `Ok(())` if the scope boundaries check passed and the authorization
    ///   was set.
    /// * `Err(AuthenticationError::ScopeNotAllowed)` if the authentication
    ///   method or token restriction prohibits the scope.
    #[must_use = "discarding the result ignores scope assignment errors"]
    pub fn set_authorization_scope(&mut self, scope: ScopeInfo) -> Result<(), AuthenticationError> {
        self.validate_scope_boundaries(&scope)?;
        // Roles are only meaningful on the target they were resolved for.
        let roles = self
            .authorization
            .as_ref()
            .filter(|a| a.scope == scope)
            .and_then(|a| a.roles.clone());
        let authorization = AuthzInfo { roles, scope };
        self.authorization = Some(authorization);
        Ok(())
    }

    /// SECURITY GATE: Validate whether the scope is accessible with the current
    /// [`SecurityContext`].
    ///
    /// Perform validation whether it is possible to grant authorization for the
    /// scope based on the authentication or whether it violates the bounds
    /// of the current authentication. No check for whether the principal has
    /// any roles on the target scope.
    ///
    /// # Arguments
    ///
    /// * `scope` - The target [`ScopeInfo`] to validate against this context's
    ///   authentication method and token restrictions.
    ///
    /// # Returns
    ///
    /// * `Ok(())` if the scope transition is permitted.
    /// * `Err(AuthenticationError::ScopeNotAllowed)` if the authentication
    ///   method or token restriction prohibits the scope.
    ///
    /// # Security Notes
    ///
    /// No validations of whether the principal has any roles on the target
    /// scope are performed. This is an AuthN/AuthZ context boundaries check.
    #[must_use = "A new scope must always be checked against authentication constraints"]
    pub fn validate_scope_boundaries(&self, scope: &ScopeInfo) -> Result<(), AuthenticationError> {
        // A restricted token may only be used to obtain a token for its own
        // project; every other scope is prohibited outright. Checked once,
        // up front, instead of duplicating the `token_restriction.is_some()`
        // guard in every non-Project branch below.
        if let Some(token_restriction) = &self.token_restriction {
            match scope {
                ScopeInfo::Project { project, .. } => {
                    if let Some(tr_pid) = &token_restriction.project_id
                        && *tr_pid != project.id
                    {
                        return Err(AuthenticationError::ScopeNotAllowed);
                    }
                }
                _ => return Err(AuthenticationError::ScopeNotAllowed),
            }
        }
        // One function with every method spelled out per scope: a new method
        // does not compile until each scope has decided on it, and
        // `tools/check_security_checklist_sast.py` reads this body.
        match scope {
            ScopeInfo::Domain(_) => match &self.authentication_context {
                AuthenticationContext::Admin
                | AuthenticationContext::Ec2Credential
                | AuthenticationContext::Mapping(_)
                // The request names its target (`OpenStack-Target`); the
                // roles on it are resolved live and never carried.
                | AuthenticationContext::OAuth2AccessToken { .. }
                | AuthenticationContext::Oidc { .. }
                | AuthenticationContext::Password
                | AuthenticationContext::Totp
                | AuthenticationContext::Token(_)
                | AuthenticationContext::WebauthN
                | AuthenticationContext::WasmPlugin { .. } => Ok(()),
                AuthenticationContext::ApplicationCredential { .. }
                | AuthenticationContext::K8s(_)
                | AuthenticationContext::Trust { .. }
                | AuthenticationContext::ServiceGrant { .. }
                | AuthenticationContext::ServiceClient { .. } => {
                    Err(AuthenticationError::ScopeNotAllowed)
                }
                // A delegated subject only reaches its own project.
                AuthenticationContext::OnBehalfOf {
                    delegated_project_id,
                    ..
                } => on_behalf_of_unbounded(delegated_project_id.as_deref()),
            },
            ScopeInfo::Project { project, .. } => match &self.authentication_context {
                AuthenticationContext::Admin
                | AuthenticationContext::Oidc { .. }
                | AuthenticationContext::Ec2Credential
                | AuthenticationContext::K8s(_)
                | AuthenticationContext::Mapping(_)
                | AuthenticationContext::OAuth2AccessToken { .. }
                | AuthenticationContext::Password
                | AuthenticationContext::Totp
                | AuthenticationContext::Token(_)
                | AuthenticationContext::WebauthN
                | AuthenticationContext::WasmPlugin { .. } => Ok(()),
                AuthenticationContext::ApplicationCredential {
                    application_credential,
                    ..
                } => {
                    if application_credential.project_id != project.id {
                        Err(AuthenticationError::ScopeNotAllowed)
                    } else {
                        Ok(())
                    }
                }
                // Only the trust's own project, and only for a context rebuilt
                // without a bearer token (EC2 redemption): a presented trust
                // token never rescopes. See I4 in
                // `doc/src/contributor/security-model.md`.
                AuthenticationContext::Trust { trust, token } => {
                    if token.is_some() || trust.project_id.as_deref() != Some(project.id.as_str()) {
                        Err(AuthenticationError::ScopeNotAllowed)
                    } else {
                        Ok(())
                    }
                }
                // A service grant is bound to its own target project (ADR 0036
                // §5).
                AuthenticationContext::ServiceGrant { grant, .. } => {
                    if grant.target.project_id() != project.id {
                        Err(AuthenticationError::ScopeNotAllowed)
                    } else {
                        Ok(())
                    }
                }
                AuthenticationContext::ServiceClient { .. } => {
                    Err(AuthenticationError::ScopeNotAllowed)
                }
                AuthenticationContext::OnBehalfOf {
                    delegated_project_id,
                    ..
                } => match delegated_project_id {
                    Some(delegated) if *delegated != project.id => {
                        Err(AuthenticationError::ScopeNotAllowed)
                    }
                    Some(_) | None => Ok(()),
                },
            },
            ScopeInfo::TrustProject(_) => match &self.authentication_context {
                AuthenticationContext::Admin
                | AuthenticationContext::Ec2Credential
                | AuthenticationContext::Password
                | AuthenticationContext::Totp
                | AuthenticationContext::Token(_)
                | AuthenticationContext::WasmPlugin { .. } => Ok(()),
                AuthenticationContext::Trust { .. } => Err(AuthenticationError::Forbidden),
                AuthenticationContext::ApplicationCredential { .. }
                | AuthenticationContext::K8s(_)
                | AuthenticationContext::Oidc { .. }
                | AuthenticationContext::WebauthN
                | AuthenticationContext::Mapping(_)
                | AuthenticationContext::ServiceGrant { .. }
                | AuthenticationContext::ServiceClient { .. }
                | AuthenticationContext::OAuth2AccessToken { .. }
                | AuthenticationContext::OnBehalfOf { .. } => {
                    Err(AuthenticationError::ScopeNotAllowed)
                }
            },
            ScopeInfo::System(_) => match &self.authentication_context {
                AuthenticationContext::Admin
                | AuthenticationContext::Ec2Credential
                | AuthenticationContext::Mapping(_)
                | AuthenticationContext::OAuth2AccessToken { .. }
                | AuthenticationContext::Password
                | AuthenticationContext::Totp
                | AuthenticationContext::Token(_)
                | AuthenticationContext::WebauthN
                | AuthenticationContext::WasmPlugin { .. } => Ok(()),
                AuthenticationContext::ApplicationCredential { .. }
                | AuthenticationContext::K8s(_)
                | AuthenticationContext::Oidc { .. }
                | AuthenticationContext::Trust { .. }
                | AuthenticationContext::ServiceGrant { .. }
                | AuthenticationContext::ServiceClient { .. }
                | AuthenticationContext::OnBehalfOf { .. } => {
                    Err(AuthenticationError::ScopeNotAllowed)
                }
            },
            ScopeInfo::Unscoped => match &self.authentication_context {
                // The service acting as itself holds no roles anywhere, and a
                // user's own access token names no target.
                AuthenticationContext::Oidc { .. }
                | AuthenticationContext::Password
                | AuthenticationContext::Ec2Credential
                | AuthenticationContext::Totp
                | AuthenticationContext::Admin
                | AuthenticationContext::Token(_)
                | AuthenticationContext::WebauthN
                | AuthenticationContext::Mapping(_)
                | AuthenticationContext::WasmPlugin { .. }
                | AuthenticationContext::ServiceClient { .. }
                | AuthenticationContext::OAuth2AccessToken { .. } => Ok(()),
                AuthenticationContext::ApplicationCredential { .. }
                | AuthenticationContext::K8s(_)
                | AuthenticationContext::Trust { .. }
                | AuthenticationContext::ServiceGrant { .. }
                | AuthenticationContext::OnBehalfOf { .. } => {
                    Err(AuthenticationError::ScopeNotAllowed)
                }
            },
        }
    }
}

/// Domain scopes are only reachable by an on-behalf-of chain whose subject
/// had no delegation boundary of its own.
fn on_behalf_of_unbounded(delegated_project_id: Option<&str>) -> Result<(), AuthenticationError> {
    match delegated_project_id {
        None => Ok(()),
        Some(_) => Err(AuthenticationError::ScopeNotAllowed),
    }
}
