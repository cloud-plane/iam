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
//! The authenticated principal and its identity.

use std::collections::HashMap;

use derive_builder::Builder;
use tracing::warn;
use uuid::{Uuid, uuid};

use crate::auth::AuthenticationError;
use crate::error::BuilderError;
use crate::identity::{Group, UserCore, UserResponse};
use crate::resource::DomainRef;

/// Namespace UUID for the virtual ID generation based on the UUIDv5.
pub(super) const NAMESPACE_UUID: Uuid = uuid!("96f0e3b8-0d21-41bc-bd0d-457da94345f9");

/// Principal information.
///
/// Represent an entity that is trying to perform an action.
#[derive(Builder, Clone, Debug, PartialEq)]
#[builder(build_fn(error = "BuilderError"))]
#[builder(setter(into, strip_option))]
pub struct PrincipalInfo {
    /// Principal identity.
    pub identity: IdentityInfo,
}

impl PrincipalInfo {
    /// Returns the domain ID of the principal.
    ///
    /// Extracted from the underlying identity variant:
    /// - For `User` identity: returns the user's domain ID.
    /// - For workload `Principal` identity: returns the principal's domain ID
    ///   if the domain has been resolved.
    #[must_use]
    pub fn domain_id(&self) -> Option<String> {
        match &self.identity {
            IdentityInfo::User(user) => {
                if let Some(domain) = &user.user_domain {
                    Some(domain.id.clone())
                } else {
                    user.user
                        .as_ref()
                        .map(|user_resp| user_resp.domain_id.clone())
                        .or_else(|| user.user_core.as_ref().map(|core| core.domain_id.clone()))
                }
            }
            IdentityInfo::Principal(principal) => {
                principal.domain.as_ref().map(|domain| domain.id.clone())
            }
        }
    }

    /// Returns the user identifier for the principal.
    ///
    /// For a traditional user the result is the raw `user_id`.  For a workload
    /// principal (SPIFFE, K8s, etc.) the result is a deterministic UUIDv5
    /// derived from the principal's ID.
    ///
    /// # Returns
    ///
    /// A `String` suitable for use in assignment queries and policy evaluation.
    #[must_use]
    pub fn get_user_id(&self) -> String {
        match &self.identity {
            IdentityInfo::User(user) => user.user_id.clone(),
            // Virtual ID for the Principal not existing as a regular user.
            IdentityInfo::Principal(principal) => {
                Uuid::new_v5(&NAMESPACE_UUID, principal.id.as_bytes())
                    .simple()
                    .to_string()
            }
        }
    }

    /// Validates the principal's identity data.
    ///
    /// Checks the domain ID length constraint, then delegates to
    /// [`IdentityInfo::validate`] to verify the underlying identity variant
    /// is well-formed (user enabled, domain enabled, etc.).
    ///
    /// # Returns
    ///
    /// * `Ok(())` if the principal is valid.
    /// * `Err(AuthenticationError)` if the identity data is missing,
    ///   mismatched, or disabled.
    pub fn validate(&self) -> Result<(), AuthenticationError> {
        self.identity.validate()
    }
}

/// Principal identity information.
#[derive(Clone, Debug, PartialEq)]
pub enum IdentityInfo {
    /// A remote identity (Spiffe, SA, etc).
    Principal(PrincipalIdentityInfo),
    /// Traditional user.
    User(UserIdentityInfo),
}

impl IdentityInfo {
    /// Validates the identity data against business rules.
    ///
    /// For a user identity this verifies that the resolved user matches the
    /// `user_id`, is enabled, and the user domain is enabled.  For a workload
    /// principal it verifies that the domain is resolved and enabled.
    ///
    /// # Returns
    ///
    /// * `Ok(())` if the identity is valid.
    /// * `Err(AuthenticationError::Unauthorized)` if the resolved data is
    ///   missing, mismatched, or the user/domain is disabled.
    /// * `Err(AuthenticationError::DomainDisabled)` if the principal's domain
    ///   is disabled.
    pub fn validate(&self) -> Result<(), AuthenticationError> {
        match &self {
            Self::User(user) => user.validate(),
            Self::Principal(principal) => {
                principal.validate()?;
                if let Some(domain) = &principal.domain
                    && !domain.enabled
                {
                    return Err(AuthenticationError::DomainDisabled(domain.id.clone()));
                }
                Ok(())
            }
        }
    }
}

/// Traditional Keystone User.
#[derive(Builder, Clone, Debug, PartialEq)]
#[builder(build_fn(error = "BuilderError"))]
#[builder(setter(into, strip_option))]
pub struct UserIdentityInfo {
    /// Resolved user object.
    #[builder(default)]
    pub user: Option<UserResponse>,

    /// Minimal user data, set instead of [`Self::user`] when the request was
    /// authenticated without loading the complete user record (see
    /// `TokenApi::authorize_request_token`). Consumers needing more than
    /// identity, domain and the enabled flag must load the full user.
    #[builder(default)]
    pub user_core: Option<UserCore>,

    /// Resolved user domain information.
    #[builder(default)]
    pub user_domain: Option<DomainRef>,

    /// Resolved user groups object.
    #[builder(default)]
    pub user_groups: Vec<Group>,

    /// User id.
    pub user_id: String,
}

impl UserIdentityInfo {
    /// Validates the user identity data against business rules.
    ///
    /// Checks:
    /// 1. The resolved [`UserResponse`] must be present and its `id` must match
    ///    the `user_id` attribute.
    /// 2. The user must be enabled.
    /// 3. The user domain must be present and enabled.
    ///
    /// # Returns
    ///
    /// * `Ok(())` if all checks pass.
    /// * `Err(AuthenticationError::Unauthorized)` if the user data is missing,
    ///   the domain data is missing, or the IDs don't match.
    /// * `Err(AuthenticationError::UserDisabled)` if the user is disabled.
    /// * `Err(AuthenticationError::UserDomainDisabled)` if the user domain is
    ///   disabled.
    pub fn validate(&self) -> Result<(), AuthenticationError> {
        // TODO: all validations (disabled user, locked, etc) should be placed
        // here since every authentication method goes different way and
        // we risk missing validations
        if self.user_id.is_empty() || self.user_id.len() > 64 {
            return Err(validator::ValidationError::new(
                "user id must be >1 and <64 characters long",
            )
            .into());
        }
        let (id, enabled) = match (&self.user, &self.user_core) {
            (Some(user), _) => (&user.id, user.enabled),
            (None, Some(core)) => (&core.id, core.enabled),
            (None, None) => {
                warn!(
                    "User data must be resolved in the AuthenticatedInfo before validating: {:?}",
                    self
                );
                return Err(AuthenticationError::Unauthorized);
            }
        };
        if *id != self.user_id {
            warn!(
                "User data does not match the user_id attribute: {} vs {}",
                self.user_id, id
            );
            return Err(AuthenticationError::Unauthorized);
        }
        if !enabled {
            return Err(AuthenticationError::UserDisabled(self.user_id.clone()));
        }
        if let Some(user_domain) = &self.user_domain {
            if !user_domain.enabled {
                return Err(AuthenticationError::UserDomainDisabled);
            }
        } else {
            warn!(
                "User domain data must be resolved in the AuthenticatedInfo before validating: {:?}",
                self
            );
            return Err(AuthenticationError::Unauthorized);
        }

        Ok(())
    }
}

/// Workload principal.
#[derive(Builder, Clone, Debug, PartialEq)]
#[builder(build_fn(error = "BuilderError"))]
#[builder(setter(into, strip_option))]
pub struct PrincipalIdentityInfo {
    /// Metadata about the workload environment.
    /// This allows OPA/Keystone to verify specific attributes like
    /// 'repository'.
    #[builder(default)]
    pub attributes: HashMap<String, String>,

    /// Domain the principal belongs to.
    #[builder(default)]
    pub domain: Option<DomainRef>,

    /// The unique identifier for the workload (e.g., SPIFFE ID or GitHub
    /// Subject).
    pub id: String,

    /// The source of the identity (e.g., "https://token.actions.githubusercontent.com").
    pub issuer: String,

    /// Human-readable name resolved by the mapping engine (e.g., mapping rule's
    /// user_name). Set when authentication goes through a mapping-based
    /// provider (mapping, k8s_auth, etc.) and the matched rule specifies a
    /// user identity.
    #[builder(default)]
    pub resolved_user_name: Option<String>,
}

impl PrincipalIdentityInfo {
    /// Validates the workload principal identity data.
    ///
    /// Checks that the `id` and `issuer` fields are non-empty.
    ///
    /// # Returns
    ///
    /// * `Ok(())` if the identity is valid.
    /// * `Err(AuthenticationError::Unauthorized)` if `id` or `issuer` is empty.
    pub fn validate(&self) -> Result<(), AuthenticationError> {
        if self.id.is_empty() {
            return Err(AuthenticationError::Unauthorized);
        }
        if self.issuer.is_empty() {
            return Err(AuthenticationError::Unauthorized);
        }
        Ok(())
    }
}
