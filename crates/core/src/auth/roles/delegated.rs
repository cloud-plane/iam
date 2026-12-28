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
//! Roles bounded by a delegation: trust, service grant, on-behalf-of and
//! token restriction.

use std::collections::HashSet;

use openstack_keystone_core_types::assignment::{
    AssignmentProviderError, RoleAssignmentListParametersBuilder,
};
use openstack_keystone_core_types::role::RoleRef;
use tracing::debug;

use super::{assignments_to_roles, resolve_project_default_roles};
use crate::auth::{
    AuthenticationError, ExecutionContext, IntoAuthContext, SecurityContext, TrustProjectInfo,
};
use crate::keystone::ServiceState;

// Resolve effective roles for a trust scope.
pub(super) async fn resolve_trust_roles(
    state: &ServiceState,
    tpi: &TrustProjectInfo,
) -> Result<Vec<RoleRef>, AuthenticationError> {
    let trustor_assignments = state
        .provider
        .get_assignment_provider()
        .list_role_assignments(
            &ExecutionContext::internal(state),
            &RoleAssignmentListParametersBuilder::default()
                .user_id(tpi.trust.trustor_user_id.clone())
                .project_id(tpi.project.id.clone())
                .include_names(true)
                .effective(true)
                .resolve_implied_roles(true)
                .build()
                .map_err(AssignmentProviderError::from)?,
        )
        .await
        .auth_context("resolving trust role assignments")?;

    if let Some(trust_roles) = &tpi.trust.roles {
        let trustor_role_ids: HashSet<String> = trustor_assignments
            .iter()
            .map(|a| a.role_id.clone())
            .collect();
        let mut trust_roles = trust_roles.clone();
        state
            .provider
            .get_role_provider()
            .expand_implied_roles(&ExecutionContext::internal(state), &mut trust_roles)
            .await
            .auth_context("expanding implied roles for trust")?;

        if !trust_roles
            .iter()
            .all(|role| trustor_role_ids.contains(&role.id))
        {
            debug!(
                "Trust roles {:?} are missing for the trustor {:?}",
                trust_roles, trustor_role_ids
            );
            return Err(AuthenticationError::ActorHasNoRolesOnTarget);
        }
        trust_roles.retain_mut(|role| role.domain_id.is_none());
        Ok(trust_roles)
    } else {
        assignments_to_roles(trustor_assignments)
    }
}

// Resolve the effective roles of a service grant on its target project
// (ADR 0036 §5): the grant's roles, expanded by implication, intersected
// with the grantor's live effective roles on the project. An empty result
// means the grantor lost every delegated role.
pub(super) async fn resolve_service_grant_roles(
    state: &ServiceState,
    ctx: &SecurityContext,
    grant: &openstack_keystone_core_types::service_grant::ServiceGrant,
    project_id: &str,
) -> Result<Vec<RoleRef>, AuthenticationError> {
    if grant.target.project_id() != project_id {
        return Err(AuthenticationError::ScopeNotAllowed);
    }
    let grantor_assignments = state
        .provider
        .get_assignment_provider()
        .list_role_assignments(
            &ExecutionContext::internal(state),
            &RoleAssignmentListParametersBuilder::default()
                .user_id(ctx.principal().get_user_id())
                .project_id(project_id)
                .include_names(true)
                .effective(true)
                .resolve_implied_roles(true)
                .build()
                .map_err(AssignmentProviderError::from)?,
        )
        .await
        .auth_context("resolving service grant role assignments")?;

    let mut granted: Vec<RoleRef> = grant
        .role_ids
        .iter()
        .map(|id| RoleRef {
            id: id.clone(),
            name: None,
            domain_id: None,
        })
        .collect();
    state
        .provider
        .get_role_provider()
        .expand_implied_roles(&ExecutionContext::internal(state), &mut granted)
        .await
        .auth_context("expanding implied roles for service grant")?;
    let granted: HashSet<String> = granted.into_iter().map(|r| r.id).collect();

    let mut seen = HashSet::new();
    let roles = assignments_to_roles(
        grantor_assignments
            .into_iter()
            .filter(|a| granted.contains(&a.role_id) && seen.insert(a.role_id.clone()))
            .collect(),
    )?;
    if roles.is_empty() {
        return Err(AuthenticationError::ActorHasNoRolesOnTarget);
    }
    Ok(roles)
}

// Resolve roles from a token restriction on a project scope.
pub(super) async fn resolve_project_token_restriction_roles(
    state: &ServiceState,
    restriction: &openstack_keystone_core_types::token::TokenRestriction,
) -> Result<Vec<RoleRef>, AuthenticationError> {
    if let Some(roles) = &restriction.roles {
        return Ok(roles.clone());
    }

    let mut roles = restriction
        .role_ids
        .iter()
        .map(|rid| RoleRef {
            id: rid.clone(),
            name: None,
            domain_id: None,
        })
        .collect();
    state
        .provider
        .get_role_provider()
        .expand_implied_roles(&ExecutionContext::internal(state), &mut roles)
        .await
        .auth_context("expanding token restriction roles")?;
    Ok(roles)
}

// An on-behalf-of chain whose subject was an application credential
// stays bounded by that credential's roles on every hop (ADR 0036 §6.3).
pub(super) async fn resolve_on_behalf_of_roles(
    state: &ServiceState,
    ctx: &SecurityContext,
    ceiling: &[String],
    project_id: &str,
) -> Result<Vec<RoleRef>, AuthenticationError> {
    let live = resolve_project_default_roles(state, ctx, project_id).await?;
    let mut seen = HashSet::new();
    let roles: Vec<RoleRef> = live
        .into_iter()
        .filter(|role| ceiling.contains(&role.id) && seen.insert(role.id.clone()))
        .collect();
    if roles.is_empty() {
        return Err(AuthenticationError::ActorHasNoRolesOnTarget);
    }
    Ok(roles)
}

#[cfg(test)]
mod tests;
