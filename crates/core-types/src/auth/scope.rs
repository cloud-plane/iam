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
//! Authorization scope and the roles bound to it.

use derive_builder::Builder;

use crate::auth::AuthenticationError;
use crate::error::BuilderError;
use crate::resource::{DomainRef, ProjectRef};
use crate::role::RoleRef;
use crate::trust::Trust;

/// Authorization information.
#[derive(Builder, Clone, Debug, PartialEq)]
#[builder(build_fn(error = "BuilderError"))]
#[builder(setter(into, strip_option))]
pub struct AuthzInfo {
    /// Effective roles on the authorization scope.
    #[builder(default)]
    pub(crate) roles: Option<Vec<RoleRef>>,

    /// Scope information.
    pub scope: ScopeInfo,
}

impl AuthzInfo {
    /// Returns the effective roles resolved for this authorization scope.
    ///
    /// For a scoped context this is expected to be `Some` with a non-empty
    /// list after role resolution in
    /// `core::auth::ValidatedSecurityContext::new_for_scope`. An unscoped
    /// context may legitimately return `None`.
    ///
    /// # Returns
    ///
    /// * `Some(&[RoleRef])` with the resolved roles, if populated.
    /// * `None` if roles have not been resolved or the scope is unscoped.
    #[must_use]
    pub fn effective_roles(&self) -> Option<&[RoleRef]> {
        self.roles.as_deref()
    }

    /// Appends roles to the authorization, converting each item via
    /// `Into<RoleRef>`.
    ///
    /// If `roles` is not yet set, a new vector is allocated first.  The method
    /// returns `&mut Self` to allow chaining with the builder pattern.
    ///
    /// # Arguments
    ///
    /// * `iter` - An iterator over items convertible into [`RoleRef`].
    pub fn roles<I, V>(&mut self, iter: I) -> &mut Self
    where
        I: Iterator<Item = V>,
        V: Into<RoleRef>,
    {
        self.roles
            .get_or_insert_with(Vec::new)
            .extend(iter.map(Into::into));
        self
    }

    /// Sets the effective roles, replacing any existing value.
    ///
    /// # Arguments
    ///
    /// * `roles` - The complete role list resolved from the assignment backend.
    pub fn set_roles(&mut self, roles: Vec<RoleRef>) {
        self.roles = Some(roles);
    }

    /// Appends roles to the authorization, converting each item via
    /// `TryInto<RoleRef>`.
    ///
    /// If any item fails to convert, the original `roles` is preserved and an
    /// error is returned.
    ///
    /// # Arguments
    ///
    /// * `iter` - An iterator over items convertible into [`RoleRef`] via
    ///   fallible conversion.
    ///
    /// # Returns
    ///
    /// * `Ok(())` if all items converted successfully and were appended.
    /// * `Err(AuthenticationError::RoleConversionFailed)` if any item could not
    ///   be converted.
    pub fn try_set_roles<I, V>(&mut self, iter: I) -> Result<(), AuthenticationError>
    where
        I: IntoIterator<Item = V>,
        V: TryInto<RoleRef>,
    {
        let roles: Vec<RoleRef> = iter
            .into_iter()
            .map(|assignment| {
                assignment
                    .try_into()
                    .map_err(|_| AuthenticationError::RoleConversionFailed)
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.roles.get_or_insert_with(Vec::new).extend(roles);
        Ok(())
    }
}

/// Trust-project scope information.
///
/// Stored behind a `Box` in [`ScopeInfo::TrustProject`] to avoid inflating
/// the enum size for the smaller variants (Domain, System, Unscoped).
#[derive(Clone, Debug)]
pub struct TrustProjectInfo {
    /// Project information for the trust scope.
    pub project: ProjectRef,
    /// Domain information for the trust scope.
    pub project_domain: DomainRef,
    /// Trust information.
    pub trust: Trust,
}

/// Authorization information.
#[derive(Clone, Debug)]
pub enum ScopeInfo {
    /// Domain scope.
    Domain(DomainRef),
    /// Project scope.
    Project {
        /// Project information (short form: no options and tags).
        project: ProjectRef,
        /// Domain information for the project scope.
        project_domain: DomainRef,
    },
    /// System scope.
    System(String),
    /// Trust scope.
    TrustProject(Box<TrustProjectInfo>),
    /// Unscoped.
    Unscoped,
}

impl PartialEq for ScopeInfo {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Domain(a), Self::Domain(b)) => a.id == b.id && a.enabled == b.enabled,
            (
                Self::Project {
                    project: a,
                    project_domain: domain_a,
                },
                Self::Project {
                    project: b,
                    project_domain: domain_b,
                },
            ) => {
                a.id == b.id
                    && a.domain_id == b.domain_id
                    && a.enabled == b.enabled
                    && domain_a.enabled == domain_b.enabled
            }
            (Self::System(a), Self::System(b)) => a == b,
            (Self::TrustProject(a), Self::TrustProject(b)) => a.trust == b.trust,
            (Self::Unscoped, Self::Unscoped) => true,
            _ => false,
        }
    }
}

impl PartialEq for TrustProjectInfo {
    fn eq(&self, other: &Self) -> bool {
        self.trust.id == other.trust.id && self.project.id == other.project.id
    }
}

impl ScopeInfo {
    /// Validates that the scope-targeted resources exist and are enabled.
    ///
    /// - `Domain`: checks that `domain.enabled` is `true`.
    /// - `Project`: checks that `project.enabled` is `true` and that the
    ///   project's owning domain is enabled.
    /// - `System`: always valid (system scope cannot be disabled).
    /// - `TrustProject`: checks that the trust's project and project domain are
    ///   enabled.
    /// - `Unscoped`: always valid.
    ///
    /// # Returns
    ///
    /// * `Ok(())` if the scope is valid.
    /// * `Err(AuthenticationError::DomainDisabled)` if the target domain is
    ///   disabled.
    /// * `Err(AuthenticationError::ProjectDisabled)` if the target project is
    ///   disabled.
    pub fn validate(&self) -> Result<(), AuthenticationError> {
        match self {
            ScopeInfo::Domain(domain) => {
                if !domain.enabled {
                    return Err(AuthenticationError::DomainDisabled(domain.id.clone()));
                }
            }
            ScopeInfo::Project {
                project,
                project_domain,
            } => {
                if !project.enabled {
                    return Err(AuthenticationError::ProjectDisabled(project.id.clone()));
                }
                if !project_domain.enabled {
                    return Err(AuthenticationError::DomainDisabled(
                        project_domain.id.clone(),
                    ));
                }
            }
            ScopeInfo::System(_) => {}
            ScopeInfo::TrustProject(tpi) => {
                if !tpi.project.enabled {
                    return Err(AuthenticationError::ProjectDisabled(tpi.project.id.clone()));
                }
                if !tpi.project_domain.enabled {
                    return Err(AuthenticationError::DomainDisabled(
                        tpi.project_domain.id.clone(),
                    ));
                }
            }
            ScopeInfo::Unscoped => {}
        }
        Ok(())
    }
}
