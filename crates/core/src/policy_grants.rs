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

//! The roles the subject holds where the resource sits, passed to a
//! policy as data.
//!
//! Nothing is decided here. Delegation bounds are applied by authentication,
//! groups, implied roles and inheritance by the assignment provider; the policy
//! relates the resource to the projects and domains named here.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use serde::Serialize;
use thiserror::Error;

use openstack_keystone_core_types::assignment::{Assignment, RoleTarget};
use openstack_keystone_core_types::resource::{DomainListParameters, ProjectListParameters};
use openstack_keystone_core_types::role::RoleRef;

use crate::auth::{
    AuthenticationContext, AuthenticationError, ExecutionContext, IntoAuthContext, ScopeInfo,
    ValidatedSecurityContext,
};
use crate::keystone::ServiceState;
use crate::policy::{Credentials, PolicyError};

/// Target system role assignments are stored on.
const SYSTEM_TARGET: &str = "system";
/// The whole system, as policies know it: a role there covers any system.
const WHOLE_SYSTEM: &str = "all";

/// The id a system is known by to the policies.
fn system_id(id: String) -> String {
    if id == SYSTEM_TARGET {
        WHOLE_SYSTEM.to_string()
    } else {
        id
    }
}

/// Where the resource, or one of its parts, sits.
#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Place {
    Project(String),
    Domain(String),
    /// The whole system, where the global resources sit. Its roles are read
    /// for every subject, so naming it adds no lookup.
    System,
}

/// `input.facts`: global role names per place.
#[derive(Clone, Debug, Default, Serialize)]
pub struct Facts {
    systems: BTreeMap<String, BTreeSet<String>>,
    domains: BTreeMap<String, BTreeSet<String>>,
    projects: BTreeMap<String, BTreeSet<String>>,
    /// The roles of a scoped token, counted on the resources of its scope; the
    /// system roles without a scope.
    anywhere: BTreeSet<String>,
    /// The roles that count on every resource, for the global operations: the
    /// roles of a token scoped by its credential (an `admin` of any project is a
    /// cloud administrator, as it always was), the system roles for a user's own
    /// access token.
    global: BTreeSet<String>,
}

impl Facts {
    fn hold(&mut self, on: RoleTarget, roles: &[RoleRef]) {
        let names = names(roles);
        if names.is_empty() {
            return;
        }
        match on {
            RoleTarget::Project(id) => {
                self.projects.insert(id, names);
            }
            RoleTarget::Domain(id) => {
                self.domains.insert(id, names);
            }
            RoleTarget::System(id) => {
                self.systems.insert(system_id(id), names);
            }
        }
    }

    /// The roles held on the whole system.
    fn whole_system(&self) -> BTreeSet<String> {
        self.systems.get(WHOLE_SYSTEM).cloned().unwrap_or_default()
    }
}

/// Why the facts could not be read.
#[derive(Debug, Error)]
pub enum LookupError {
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error(transparent)]
    Authentication(#[from] AuthenticationError),
}

impl Facts {
    /// Facts of a token bound to a scope: its roles, held there. Needs no
    /// queries, so enforcers use it when the caller passes none.
    pub fn bound(credentials: &Credentials) -> Self {
        let roles: BTreeSet<String> = credentials.roles.iter().cloned().collect();
        let mut facts = Self {
            anywhere: roles.clone(),
            global: roles.clone(),
            ..Default::default()
        };
        if roles.is_empty() {
            return facts;
        }
        if let Some(id) = &credentials.system {
            facts.systems.insert(system_id(id.clone()), roles.clone());
        }
        if credentials.auth_type == "oauth2_access_token" {
            // A user's own access token has no scope of its own: this one was
            // bound with `OpenStack-Target`, and a role there does not count
            // on every resource.
            facts.global = facts.whole_system();
        }
        if let Some(id) = &credentials.domain_id {
            facts.domains.insert(id.clone(), roles.clone());
        }
        if let Some(id) = &credentials.project_id {
            facts.projects.insert(id.clone(), roles);
        }
        facts
    }
}

/// Facts for a resource sitting at `places`.
///
/// A scoped token is bound to its scope and keeps the roles it was given,
/// whatever the resource. A user's own access token has no scope: the roles
/// on the system and on each place are resolved. Anything else without a scope
/// holds nothing.
pub async fn load_facts(
    state: &ServiceState,
    ctx: &ValidatedSecurityContext,
    places: &[Place],
) -> Result<Facts, LookupError> {
    let mut facts = Facts::default();
    let Some(authz) = ctx.authorization() else {
        return Ok(facts);
    };
    let bound = match &authz.scope {
        ScopeInfo::Unscoped => None,
        ScopeInfo::Project { project, .. } => Some(RoleTarget::Project(project.id.clone())),
        ScopeInfo::TrustProject(tpi) => Some(RoleTarget::Project(tpi.project.id.clone())),
        ScopeInfo::Domain(domain) => Some(RoleTarget::Domain(domain.id.clone())),
        ScopeInfo::System(id) => Some(RoleTarget::System(id.clone())),
    };
    if let Some(on) = bound {
        let roles = authz.effective_roles().unwrap_or_default();
        facts.anywhere = names(roles);
        facts.global = facts.anywhere.clone();
        facts.hold(on, roles);
        if matches!(
            ctx.authentication_context(),
            AuthenticationContext::OAuth2AccessToken { .. }
        ) {
            // The scope was asked for with `OpenStack-Target`: a role there
            // does not count on every resource.
            facts.global = facts.whole_system();
        }
        return Ok(facts);
    }
    // A token restriction bounds what may be read; nothing is read for one.
    if !matches!(
        ctx.authentication_context(),
        AuthenticationContext::OAuth2AccessToken { .. }
    ) || ctx.inner().token_restriction().is_some()
    {
        return Ok(facts);
    }

    let mut targets = vec![RoleTarget::System(SYSTEM_TARGET.to_string())];
    targets.extend(open_targets(state, places).await?);
    let user_id = ctx.inner().principal().get_user_id();
    let found = state
        .provider
        .get_assignment_provider()
        .list_user_roles_on_targets(&ExecutionContext::internal(state), &user_id, &targets)
        .await
        .auth_context("resolving role assignments")?;
    for (target, assignments) in found {
        facts.hold(target, &roles(assignments)?);
    }
    facts.anywhere = facts.whole_system();
    facts.global = facts.whole_system();
    Ok(facts)
}

/// The names of `roles`. A domain role is not named: its name may be that of a
/// global role.
fn names(roles: &[RoleRef]) -> BTreeSet<String> {
    roles
        .iter()
        .filter(|role| role.domain_id.is_none())
        .filter_map(|role| role.name.clone())
        .collect()
}

fn roles(assignments: Vec<Assignment>) -> Result<Vec<RoleRef>, AuthenticationError> {
    assignments
        .into_iter()
        .map(|assignment| {
            assignment
                .try_into()
                .map_err(|_| AuthenticationError::RoleConversionFailed)
        })
        .collect()
}

/// The places a token could be scoped to: the known ones, enabled along with
/// their domain. All projects and all domains are read at once.
async fn open_targets(
    state: &ServiceState,
    places: &[Place],
) -> Result<Vec<RoleTarget>, LookupError> {
    let exec = ExecutionContext::internal(state);
    let resources = state.provider.get_resource_provider();
    let places: BTreeSet<&Place> = places.iter().collect();

    let project_ids: HashSet<String> = places
        .iter()
        .filter_map(|place| match place {
            Place::Project(id) => Some(id.clone()),
            Place::Domain(_) | Place::System => None,
        })
        .collect();
    // An empty `ids` filter would list everything.
    let projects = if project_ids.is_empty() {
        Vec::new()
    } else {
        resources
            .list_projects(
                &exec,
                &ProjectListParameters {
                    ids: Some(project_ids),
                    ..Default::default()
                },
            )
            .await
            .auth_context("reading projects")?
    };

    let domain_ids: HashSet<String> = places
        .iter()
        .filter_map(|place| match place {
            Place::Domain(id) => Some(id.clone()),
            Place::Project(_) | Place::System => None,
        })
        .chain(projects.iter().map(|project| project.domain_id.clone()))
        .collect();
    if domain_ids.is_empty() {
        return Ok(Vec::new());
    }
    let domains: HashMap<String, _> = resources
        .list_domains(
            &exec,
            &DomainListParameters {
                ids: Some(domain_ids),
                ..Default::default()
            },
        )
        .await
        .auth_context("reading domains")?
        .into_iter()
        .map(|domain| (domain.id.clone(), domain))
        .collect();

    let of_projects = projects.iter().filter_map(|project| {
        let scope = ScopeInfo::Project {
            project: project.into(),
            project_domain: domains.get(&project.domain_id)?.into(),
        };
        scope
            .validate()
            .is_ok()
            .then(|| RoleTarget::Project(project.id.clone()))
    });
    let of_domains = places.iter().filter_map(|place| {
        let Place::Domain(id) = place else {
            return None;
        };
        let scope = ScopeInfo::Domain(domains.get(id)?.into());
        scope
            .validate()
            .is_ok()
            .then(|| RoleTarget::Domain(id.clone()))
    });
    Ok(of_projects.chain(of_domains).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::CredentialsBuilder;

    fn credentials(auth_type: &str, system: Option<&str>) -> Credentials {
        let mut builder = CredentialsBuilder::default();
        builder
            .is_admin(false)
            .user_id("u")
            .auth_type(auth_type)
            .is_delegated(false)
            .roles(vec!["admin".to_string()])
            .project_id("p");
        if let Some(system) = system {
            builder.system(system);
        }
        builder.build().expect("credentials")
    }

    /// A role on the project a token is scoped to counts on every resource.
    #[test]
    fn test_bound_scoped_token_keeps_roles_anywhere() {
        let facts = Facts::bound(&credentials("password", None));
        assert_eq!(facts.anywhere, BTreeSet::from(["admin".to_string()]));
        assert_eq!(facts.global, BTreeSet::from(["admin".to_string()]));
        assert!(facts.systems.is_empty());
    }

    /// A user's own access token bound with `OpenStack-Target` does not: only
    /// its system roles do.
    #[test]
    fn test_bound_access_token_counts_system_roles_anywhere() {
        let facts = Facts::bound(&credentials("oauth2_access_token", None));
        assert!(facts.global.is_empty());
        // The roles of the scope still count on its resources.
        assert_eq!(facts.anywhere, BTreeSet::from(["admin".to_string()]));
        assert_eq!(facts.projects["p"], BTreeSet::from(["admin".to_string()]));

        let facts = Facts::bound(&credentials("oauth2_access_token", Some("all")));
        assert_eq!(facts.global, BTreeSet::from(["admin".to_string()]));
    }

    /// Roles are held on the system they are assigned on. `system` is how the
    /// whole system is stored, `all` how policies know it.
    #[test]
    fn test_bound_token_holds_roles_on_its_system() {
        for (system, key) in [("all", "all"), ("system", "all"), ("other", "other")] {
            let facts = Facts::bound(&credentials("password", Some(system)));
            assert_eq!(
                serde_json::to_value(&facts).expect("json")["systems"],
                serde_json::json!({ key: ["admin"] }),
                "{system}"
            );
        }
    }

    /// The same without credentials, for the scope of a token.
    #[tokio::test]
    async fn test_load_facts_keeps_the_system_of_the_scope() {
        use openstack_keystone_core_types::auth::{
            AuthzInfoBuilder, IdentityInfo, PrincipalInfo, SecurityContext, UserIdentityInfoBuilder,
        };
        use openstack_keystone_core_types::identity::UserResponseBuilder;
        use openstack_keystone_core_types::resource::DomainRef;

        let state = crate::api::tests::get_mocked_state(
            crate::provider::Provider::mocked_builder(),
            true,
            None,
        )
        .await;
        for (system, key) in [("all", "all"), ("system", "all"), ("other", "other")] {
            let user = UserResponseBuilder::default()
                .id("uid")
                .domain_id("d")
                .enabled(true)
                .name("u")
                .build()
                .expect("user");
            let authz = AuthzInfoBuilder::default()
                .roles(vec![RoleRef {
                    id: "r".to_string(),
                    name: Some("admin".to_string()),
                    domain_id: None,
                }])
                .scope(ScopeInfo::System(system.to_string()))
                .build()
                .expect("authz");
            let context = SecurityContext::test_build()
                .authentication_context(AuthenticationContext::Password)
                .principal(PrincipalInfo {
                    identity: IdentityInfo::User(
                        UserIdentityInfoBuilder::default()
                            .user_id("uid")
                            .user(user)
                            .user_domain(DomainRef {
                                id: "d".to_string(),
                                name: "d".to_string(),
                                enabled: true,
                            })
                            .build()
                            .expect("identity"),
                    ),
                })
                .authorization(authz)
                .build();
            let facts = load_facts(&state, &ValidatedSecurityContext::test_new(context), &[])
                .await
                .expect("facts");
            assert_eq!(facts.systems.keys().collect::<Vec<_>>(), [key], "{system}");
            assert_eq!(facts.anywhere, BTreeSet::from(["admin".to_string()]));
        }
    }
}
