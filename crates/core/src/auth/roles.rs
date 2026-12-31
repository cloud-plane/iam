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
//! Effective roles of the principal on a scope.

use std::collections::HashSet;

use delegated::{
    resolve_project_token_restriction_roles, resolve_service_grant_roles, resolve_trust_roles,
};
use openstack_keystone_core_types::assignment::{
    AssignmentProviderError, RoleAssignmentListParametersBuilder,
};
use openstack_keystone_core_types::role::{RoleListParameters, RoleRef};

use crate::auth::{
    AuthenticationContext, AuthenticationError, ExecutionContext, IntoAuthContext, ScopeInfo,
    SecurityContext, TrustProjectInfo,
};
use crate::keystone::ServiceState;

mod delegated;

// Expand scope role information.
//
// Compute the effective roles that the principal has on the scope taking into
// consideration the authentication method.
//
// * For application_credential this returns roles frozen on the application
//   credential removing the ones the principal is not having access to anymore.
// * For trusts it returns all roles the trustor has or the ones explicitly
//   declared on the [`Trust`].
// * For project scope and token restrictions present in the context with the
//   roles attached - such roles are returned without verifying whether they are
//   directly assigned to the user. Otherwise a regular user roles on the
//   project resolving is applied.
// * For the domain scope a roles that the user is having on the domain are
//   evaluated.
// * For unscoped context an empty list is returned.
// * For system scope a lookup of all roles the user has access to on the system
//   are returned.
pub(super) async fn calculate_effective_roles(
    state: &ServiceState,
    ctx: &SecurityContext,
    scope: &ScopeInfo,
) -> Result<Vec<RoleRef>, AuthenticationError> {
    scope.validate()?;

    // Mapping engine pre-populates roles from the matched authorization.
    // Skip assignment lookup since virtual users have no role assignments.
    // Only the role ids of the rule count.
    if matches!(
        ctx.authentication_context(),
        AuthenticationContext::Mapping(_)
    ) && let Some(authz) = ctx.authorization()
        && let Some(roles) = authz.effective_roles()
        && !ctx.is_admin()
    {
        return resolve_mapping_roles(state, roles).await;
    }

    // A trust presented on a plain Project scope — e.g. an EC2 credential
    // created under a trust and redeemed at `/v3/ec2tokens`, where the scope
    // is rebuilt from the credential's project rather than the trust's own
    // `TrustProject` scope — must still have its effective roles bounded by
    // the trust's delegated role set, never the trustee's own project
    // assignments (OSSA-2026-015 defense-in-depth; mirrors the
    // application-credential handling in `resolve_project_default_roles`).
    if let AuthenticationContext::Trust { trust, .. } = ctx.authentication_context()
        && let ScopeInfo::Project {
            project,
            project_domain,
        } = scope
    {
        let tpi = TrustProjectInfo {
            trust: trust.clone(),
            project: project.clone(),
            project_domain: project_domain.clone(),
        };
        return resolve_trust_roles(state, &tpi).await;
    }

    // A service grant (ADR 0036 §5) only ever reaches its own project
    // (`validate_scope_boundaries`); its roles are the grant's roles bounded
    // by the grantor's live roles there. No admin bypass: the grant, not the
    // grantor's privileges, is the ceiling.
    if let AuthenticationContext::ServiceGrant { grant, .. } = ctx.authentication_context() {
        let ScopeInfo::Project { project, .. } = scope else {
            return Err(AuthenticationError::ScopeNotAllowed);
        };
        return resolve_service_grant_roles(state, ctx, grant, &project.id).await;
    }

    // An on-behalf-of chain whose subject was an application credential
    // stays bounded by that credential's roles on every hop (ADR 0036 §6.3).
    if let AuthenticationContext::OnBehalfOf {
        delegated_role_ids: Some(ceiling),
        ..
    } = ctx.authentication_context()
    {
        let ScopeInfo::Project { project, .. } = scope else {
            return Err(AuthenticationError::ScopeNotAllowed);
        };
        return delegated::resolve_on_behalf_of_roles(state, ctx, ceiling, &project.id).await;
    }

    let roles = match scope {
        ScopeInfo::Domain(domain) => resolve_domain_roles(state, ctx, &domain.id).await?,
        ScopeInfo::Project { project, .. } => {
            resolve_project_roles(state, ctx, &project.id).await?
        }
        ScopeInfo::System(system_id) => resolve_system_roles(state, ctx, system_id).await?,
        ScopeInfo::TrustProject(tpi) => resolve_trust_roles(state, tpi).await?,
        ScopeInfo::Unscoped => Vec::new(),
    };

    if !matches!(scope, ScopeInfo::Unscoped) && roles.is_empty() && !ctx.is_admin() {
        return Err(AuthenticationError::ActorHasNoRolesOnTarget);
    }

    Ok(roles)
}

// The roles of a mapping rule, described by the role store. The name and domain
// stored in the rule are whatever the ruleset author wrote, and policies match
// on the name. A role deleted under the rule is dropped.
async fn resolve_mapping_roles(
    state: &ServiceState,
    assigned: &[RoleRef],
) -> Result<Vec<RoleRef>, AuthenticationError> {
    let role_provider = state.provider.get_role_provider();
    let exec = ExecutionContext::internal(state);
    let mut roles = Vec::with_capacity(assigned.len());
    for role in assigned {
        if let Some(role) = role_provider
            .get_role(&exec, &role.id)
            .await
            .auth_context("fetching mapped role")?
        {
            roles.push(RoleRef::from(role));
        }
    }
    Ok(roles)
}

// Resolve effective roles for a domain scope.
async fn resolve_domain_roles(
    state: &ServiceState,
    ctx: &SecurityContext,
    domain_id: &str,
) -> Result<Vec<RoleRef>, AuthenticationError> {
    let user_id = ctx.principal().get_user_id();
    let assignments = state
        .provider
        .get_assignment_provider()
        .list_role_assignments(
            &ExecutionContext::internal(state),
            &RoleAssignmentListParametersBuilder::default()
                .user_id(&user_id)
                .domain_id(domain_id)
                .include_names(true)
                .effective(true)
                .resolve_implied_roles(true)
                .build()
                .map_err(AssignmentProviderError::from)?,
        )
        .await
        .auth_context("resolving role assignments")?;
    assignments_to_roles(assignments)
}

// Resolve effective roles for a project scope.
async fn resolve_project_roles(
    state: &ServiceState,
    ctx: &SecurityContext,
    project_id: &str,
) -> Result<Vec<RoleRef>, AuthenticationError> {
    if let Some(restriction) = ctx.token_restriction()
        && !restriction.role_ids.is_empty()
    {
        return resolve_project_token_restriction_roles(state, restriction).await;
    }

    resolve_project_default_roles(state, ctx, project_id).await
}

// Resolve project-scoped roles using the default assignment-based logic.
pub(super) async fn resolve_project_default_roles(
    state: &ServiceState,
    ctx: &SecurityContext,
    project_id: &str,
) -> Result<Vec<RoleRef>, AuthenticationError> {
    let user_id = ctx.principal().get_user_id();
    let assignments = state
        .provider
        .get_assignment_provider()
        .list_role_assignments(
            &ExecutionContext::internal(state),
            &RoleAssignmentListParametersBuilder::default()
                .user_id(&user_id)
                .project_id(project_id)
                .include_names(true)
                .effective(true)
                .resolve_implied_roles(true)
                .build()
                .map_err(AssignmentProviderError::from)?,
        )
        .await
        .auth_context("resolving role assignments")?;

    match ctx.authentication_context() {
        AuthenticationContext::ApplicationCredential {
            application_credential,
            ..
        } => {
            let user_role_ids: HashSet<String> =
                assignments.iter().map(|a| a.role_id.clone()).collect();
            let restricted = application_credential
                .roles
                .iter()
                .filter(|role| user_role_ids.contains(&role.id))
                .cloned()
                .collect();
            Ok(restricted)
        }
        // The user's own assignments, unfiltered. `calculate_effective_roles`
        // applies the ceiling of an on-behalf-of chain to this result and
        // resolves trust and service grant roles elsewhere. Spelled out so
        // that a new method has to decide whether it restricts them.
        AuthenticationContext::Oidc { .. }
        | AuthenticationContext::K8s(_)
        | AuthenticationContext::Password
        | AuthenticationContext::Admin
        | AuthenticationContext::Token(_)
        | AuthenticationContext::WebauthN
        | AuthenticationContext::Mapping(_)
        | AuthenticationContext::Ec2Credential
        | AuthenticationContext::Totp
        | AuthenticationContext::WasmPlugin { .. }
        | AuthenticationContext::ServiceClient { .. }
        | AuthenticationContext::OAuth2AccessToken { .. }
        | AuthenticationContext::OnBehalfOf { .. }
        | AuthenticationContext::Trust { .. }
        | AuthenticationContext::ServiceGrant { .. } => assignments_to_roles(assignments),
    }
}

// Resolve effective roles for a system scope.
async fn resolve_system_roles(
    state: &ServiceState,
    ctx: &SecurityContext,
    system_id: &str,
) -> Result<Vec<RoleRef>, AuthenticationError> {
    if matches!(ctx.authentication_context(), AuthenticationContext::Admin) {
        let roles = state
            .provider
            .get_role_provider()
            .list_roles(
                &ExecutionContext::internal(state),
                &RoleListParameters {
                    name: Some("reader".into()),
                    skip_options: true,
                    ..Default::default()
                },
            )
            .await
            .auth_context("searching reader role")?
            .into_iter()
            .map(|role| role.into())
            .collect();
        return Ok(roles);
    }

    let user_id = ctx.principal().get_user_id();
    let assignments = state
        .provider
        .get_assignment_provider()
        .list_role_assignments(
            &ExecutionContext::internal(state),
            &RoleAssignmentListParametersBuilder::default()
                .user_id(&user_id)
                .system_id(system_id)
                .include_names(true)
                .effective(true)
                .resolve_implied_roles(true)
                .build()
                .map_err(AssignmentProviderError::from)?,
        )
        .await
        .auth_context("resolving role assignments")?;
    assignments_to_roles(assignments)
}

// Convert a list of role assignments into [`RoleRef`] values.
pub(super) fn assignments_to_roles(
    assignments: Vec<openstack_keystone_core_types::assignment::Assignment>,
) -> Result<Vec<RoleRef>, AuthenticationError> {
    assignments
        .into_iter()
        .map(|a| {
            a.try_into()
                .map_err(|_| AuthenticationError::RoleConversionFailed)
        })
        .collect::<Result<Vec<_>, _>>()
}

#[cfg(test)]
mod tests;
