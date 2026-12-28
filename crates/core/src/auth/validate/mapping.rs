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
//! Plugin binding and authorization of `mapping` contexts.

use openstack_keystone_core_types::mapping::authorization::Authorization;
use openstack_keystone_core_types::mapping::resolution::IdentitySource;
use openstack_keystone_core_types::role::RoleRef;
use tracing::debug;

use super::check_plugin_valid_since;
use crate::auth::{
    AuthenticationError, AuthzInfoBuilder, ExecutionContext, IntoAuthContext, ScopeInfo,
    SecurityContext,
};
use crate::keystone::ServiceState;

// Plugin version binding for a `mapping`-mode dynamic auth
// plugin (ADR 0025 §4 "Plugin-version binding for mapping
// mode"), mirroring the `full_auth` `valid_since` check in
// `validate_wasm_plugin`. On token re-verification (`ctx.token()` is `Some`;
// `None` during a fresh mint), if the ruleset that produced
// this mapping is sourced from a WASM plugin whose
// `valid_since` was bumped past the token's `issued_at`, the
// token is stale and rejected exactly like a `full_auth`
// plugin patch invalidates its outstanding tokens. The
// plugin name is recovered from the ruleset's own
// `IdentitySource::WasmPlugin`, so no per-plugin hash has to
// be embedded in the (unextendable) `FernetToken` payload.
//
// Not reachable in production today (ADR §4/§8 amendment):
// a `mapping`-mode token carries only `methods = ["mapped"]`
// with no `mapping_id`, and `TokenService::
// validate_to_context_impl` reconstructs re-verified,
// non-ApplicationCredential/Trust tokens as
// `AuthenticationContext::Token`, never `Mapping` - so
// `ctx.token()` and a `Mapping` context are never both
// present outside a hand-built test `SecurityContext`. Kept
// as the documented, correct-if-ever-reachable behavior
// rather than removed, since the underlying design intent
// (recover the plugin from the matched ruleset) is still
// right if a future change threads a mapping identifier
// through re-verification.
pub(super) async fn check_plugin_binding(
    state: &ServiceState,
    ctx: &SecurityContext,
    mapping_id: &str,
) -> Result<(), AuthenticationError> {
    if let Some(token) = ctx.token() {
        let ruleset = state
            .provider
            .get_mapping_provider()
            .get_ruleset(&ExecutionContext::internal(state), mapping_id)
            .await
            .auth_context("loading mapping ruleset for plugin version binding")?;
        if let Some(IdentitySource::WasmPlugin { plugin_name }) =
            ruleset.as_ref().map(|r| &r.source)
        {
            check_plugin_valid_since(state, plugin_name, token).await?;
        }
    }
    Ok(())
}

/// Give a `mapping` context the authorization, with roles, of the requested
/// scope.
///
/// Roles already derived during `authenticate_ephemeral` are used as they are.
/// Otherwise they come from the virtual user's authorization for the scope.
/// A scope without a matching authorization is left without roles, which the
/// caller rejects.
pub(super) async fn hydrate_authorization(
    state: &ServiceState,
    ctx: &mut SecurityContext,
    virtual_user_id: String,
    is_system: bool,
    requested: Option<ScopeInfo>,
) -> Result<(), AuthenticationError> {
    // A stored-scope context (mapping SVID paths) requests what it carries.
    let scope = match requested {
        Some(scope) => scope,
        None => ctx
            .authorization()
            .ok_or(AuthenticationError::SecurityContextNotResolved)?
            .scope
            .clone(),
    };
    // A system principal asking for no scope means system scope.
    let scope = if is_system && matches!(scope, ScopeInfo::Unscoped) {
        let system = ScopeInfo::System("all".into());
        ctx.set_authorization_scope(system.clone())?;
        system
    } else {
        scope
    };

    // Roles are only reused on the target they were resolved for, so read them
    // after the scope is final.
    let prepopulated = ctx
        .authorization()
        .filter(|a| a.scope == scope)
        .and_then(|a| a.effective_roles())
        .map(<[RoleRef]>::to_vec);

    debug!(
        virtual_user_id,
        is_system,
        ?scope,
        prepopulated = prepopulated.as_ref().map(Vec::len),
        "mapping: hydrating authorization"
    );

    let roles = match prepopulated {
        // Skips a storage read that could race with Raft replication on
        // follower nodes.
        Some(roles) => Some(roles),
        // Nothing to derive for unscoped, and the read would race likewise.
        None if matches!(scope, ScopeInfo::Unscoped) => {
            let _ = ctx.set_authorization_scope(scope);
            return Ok(());
        }
        None => {
            let virtual_user = get_virtual_user_or_error(state, &virtual_user_id).await?;
            roles_for_scope(&virtual_user.authorizations, &scope)
        }
    };

    if let Some(roles) = roles {
        let authorization = AuthzInfoBuilder::default()
            .scope(scope)
            .roles(roles)
            .build()
            .map_err(AuthenticationError::from)?;
        ctx.set_authorization(authorization);
    }
    Ok(())
}

/// Roles of the first authorization that names exactly the target of `scope`.
fn roles_for_scope(authorizations: &[Authorization], scope: &ScopeInfo) -> Option<Vec<RoleRef>> {
    match scope {
        ScopeInfo::Domain(domain) => authorizations.iter().find_map(|a| match a {
            Authorization::Domain { domain_id, roles } if *domain_id == domain.id => {
                Some(roles.clone())
            }
            _ => None,
        }),
        ScopeInfo::Project {
            project,
            project_domain,
        } => authorizations.iter().find_map(|a| match a {
            Authorization::Project {
                project_id,
                project_domain_id,
                roles,
            } if *project_id == project.id && *project_domain_id == project_domain.id => {
                Some(roles.clone())
            }
            _ => None,
        }),
        ScopeInfo::System(target) => authorizations.iter().find_map(|a| match a {
            Authorization::System { system_id, roles } if system_id == target => {
                Some(roles.clone())
            }
            _ => None,
        }),
        ScopeInfo::Unscoped | ScopeInfo::TrustProject(_) => None,
    }
}

// Expand scope role information.
// Fetch the virtual user shadow record from storage.
async fn get_virtual_user_or_error(
    state: &ServiceState,
    virtual_user_id: &str,
) -> Result<openstack_keystone_core_types::mapping::VirtualUser, AuthenticationError> {
    let exec = ExecutionContext::internal(state);
    state
        .provider
        .get_mapping_provider()
        .get_virtual_user(&exec, virtual_user_id)
        .await
        .auth_context("fetching virtual user for scope resolution")?
        .ok_or(AuthenticationError::ActorHasNoRolesOnTarget)
        .auth_context("virtual user not found")
}

#[cfg(test)]
mod tests;
