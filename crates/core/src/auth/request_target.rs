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

//! # Per-request target and the internal operation check
//!
//! A user's own `openstack:api` token is unscoped and carries no roles. The
//! request names its target in the `OpenStack-Target` header (vision §5.1), and
//! this module answers "may this subject act on that target":
//!
//! * [`bind_target`] resolves the named project, domain or system against live
//!   state and returns the subject's context bound to it, with the effective
//!   roles resolved now, bounded by the authentication chain. The token is
//!   never rescoped and nothing is stored: the roles live for this request.
//! * [`check_operation`] asks the policy engine whether the subject may do one
//!   operation on that target. Policies see the same input as for a scoped
//!   token, so none has to be rewritten; a permission engine can replace the
//!   role lookup here later without touching a caller.

use serde_json::Value;
use thiserror::Error;

use openstack_keystone_core_types::auth::*;
use openstack_keystone_core_types::resource::ResourceProviderError;

use crate::auth::{ExecutionContext, ValidatedSecurityContext};
use crate::keystone::ServiceState;
use crate::policy::PolicyError;

/// Why a request target could not be used.
#[derive(Debug, Error)]
pub enum TargetError {
    /// Resolving the target or its roles failed.
    #[error(transparent)]
    Authentication(AuthenticationError),

    /// The credential cannot take a per-request target, or its own scope
    /// differs from the one requested.
    #[error("the requested target conflicts with the credential")]
    Conflict,

    /// The policy denied the operation on the target.
    #[error("the operation is not allowed on the requested target")]
    Denied,

    /// The subject holds no roles on the target, or the chain does not allow
    /// the target.
    #[error("not authorized on the requested target")]
    Forbidden,

    /// The named project or domain does not exist or is disabled.
    #[error("the requested target does not exist")]
    NotFound,

    /// Evaluating the policy failed.
    #[error(transparent)]
    Policy(#[from] PolicyError),
}

/// Resolve the named target against live state.
///
/// # Errors
/// [`TargetError::NotFound`] for an unknown or disabled project, domain or
/// project domain.
pub async fn resolve_target(
    state: &ServiceState,
    target: &RequestTarget,
) -> Result<ScopeInfo, TargetError> {
    let exec = ExecutionContext::internal(state);
    let resources = state.provider.get_resource_provider();
    let provider = |e: ResourceProviderError| {
        TargetError::Authentication(AuthenticationError::Provider {
            source: Box::new(e),
            context: Some("resolving the request target".to_string()),
        })
    };
    match target {
        RequestTarget::Domain(id) => resources
            .get_domain_ref(&exec, id)
            .await
            .map_err(provider)?
            .filter(|d| d.enabled)
            .map(ScopeInfo::Domain)
            .ok_or(TargetError::NotFound),
        RequestTarget::Project(id) => {
            let project = resources
                .get_project_ref(&exec, id)
                .await
                .map_err(provider)?
                .filter(|p| p.enabled)
                .ok_or(TargetError::NotFound)?;
            let project_domain = resources
                .get_domain_ref(&exec, &project.domain_id)
                .await
                .map_err(provider)?
                .filter(|d| d.enabled)
                .ok_or(TargetError::NotFound)?;
            Ok(ScopeInfo::Project {
                project,
                project_domain,
            })
        }
        // System role assignments are stored on the target `system`.
        RequestTarget::System => Ok(ScopeInfo::System("system".to_string())),
    }
}

/// Does `scope` already name the requested target? Compares ids only, without
/// looking anything up.
fn names_target(scope: &ScopeInfo, target: &RequestTarget) -> bool {
    match (scope, target) {
        (ScopeInfo::Domain(domain), RequestTarget::Domain(id)) => domain.id == *id,
        (ScopeInfo::Project { project, .. }, RequestTarget::Project(id)) => project.id == *id,
        (ScopeInfo::TrustProject(tpi), RequestTarget::Project(id)) => tpi.project.id == *id,
        // Both spellings are in use for the one system scope.
        (ScopeInfo::System(system), RequestTarget::System) => {
            matches!(system.as_str(), "all" | "system")
        }
        _ => false,
    }
}

/// Bind the subject to the requested target for this request.
///
/// * A context already scoped to the target is returned as it is.
/// * A user's own access token (unscoped, role-free) is bound to the target:
///   the scope is checked against the authentication chain and the effective
///   roles are resolved live. A subject without roles on it is refused.
/// * Any other credential, whose scope is part of what authenticated it, is
///   refused when the header names another target (vision §5.3). The target is
///   not looked up, so the answer does not tell whether it exists.
///
/// # Errors
/// [`TargetError`] when the target is unknown, conflicts with the credential,
/// or the subject has no authority on it.
pub async fn bind_target(
    state: &ServiceState,
    subject: &ValidatedSecurityContext,
    target: &RequestTarget,
) -> Result<ValidatedSecurityContext, TargetError> {
    let own_scope = subject.authorization().map(|a| &a.scope);
    if own_scope.is_some_and(|scope| names_target(scope, target)) {
        return Ok(subject.clone());
    }
    if !matches!(
        subject.authentication_context(),
        AuthenticationContext::OAuth2AccessToken { .. }
    ) || own_scope.is_some_and(|scope| !matches!(scope, ScopeInfo::Unscoped))
    {
        return Err(TargetError::Conflict);
    }
    let scope = resolve_target(state, target).await?;
    ValidatedSecurityContext::new_for_scope(subject.inner().clone(), scope, state)
        .await
        .map_err(|e| match e {
            AuthenticationError::ScopeNotAllowed
            | AuthenticationError::ActorHasNoRolesOnTarget
            | AuthenticationError::Forbidden => TargetError::Forbidden,
            e => TargetError::Authentication(e),
        })
}

/// May the subject perform `operation` on `target`?
///
/// `operation` is the policy name the handler enforces
/// (`identity/resource/project/list`). The policy engine decides on the
/// subject bound to the target, with the policy's own `target` and `existing`
/// inputs. Returns the bound context for the handler to continue with.
///
/// # Errors
/// [`TargetError::Denied`] when the policy refuses, otherwise as for
/// [`bind_target`].
pub async fn check_operation(
    state: &ServiceState,
    subject: &ValidatedSecurityContext,
    target: &RequestTarget,
    operation: &'static str,
    policy_target: Value,
    existing: Option<Value>,
) -> Result<ValidatedSecurityContext, TargetError> {
    let bound = bind_target(state, subject, target).await?;
    match state
        .policy_enforcer
        .enforce(operation, &bound, policy_target, existing)
        .await
    {
        Ok(decision) if decision.allow() => Ok(bound),
        Ok(_) | Err(PolicyError::Forbidden(_)) => Err(TargetError::Denied),
        Err(e) => Err(TargetError::Policy(e)),
    }
}

#[cfg(test)]
mod tests;
