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
//! # Live evaluation of an exchanged token's chain (ADR 0026 §12)
//!
//! An external-assertion exchange yields a stateless JWT. Nothing records
//! which tokens were issued. The token instead names what it was derived from
//! ([`ExchangeChain`]), and every link is checked again against live state
//! when Keystone is asked about the token, at `/introspect` and when the API
//! accepts it ([`super::access_bearer`]). On-behalf-of chains have their own
//! evaluation ([`super::on_behalf_of::is_chain_live`]).

use openstack_keystone_core_types::auth::ScopeInfo;
use openstack_keystone_core_types::mapping::resolution::IdentitySource;
use openstack_keystone_core_types::mapping::{Authorization, VirtualUser};
use openstack_keystone_core_types::oauth2_client::{
    DelegationContext, ExchangeChain, GrantType, OpenStackAccessTokenClaims, OpenStackScope,
};
use openstack_keystone_core_types::role::RoleRef;
use thiserror::Error;

use crate::auth::ExecutionContext;
use crate::keystone::ServiceState;

/// The `amr` value of a token minted from an external assertion.
pub const EXTERNAL_ASSERTION_AMR: &str = "external_jwt";

/// A link of the chain could not be looked up. This says nothing about the
/// token, which must be reported neither live nor ended.
#[derive(Debug, Error)]
#[error("exchange chain lookup failed: {0}")]
pub struct ExchangeChainError(String);

impl ExchangeChainError {
    fn new(error: impl std::fmt::Display) -> Self {
        Self(error.to_string())
    }
}

/// Whether the chain behind `claims` still holds. Tokens that did not come
/// from an external-assertion exchange have no such chain and are live as far
/// as this check goes. A token that should carry its chain and does not is not
/// live.
///
/// The caller has verified the signature, issuer, expiry and `jti` of
/// `claims`.
///
/// # Errors
/// [`ExchangeChainError`] when a link cannot be looked up.
pub async fn is_exchange_chain_live(
    state: &ServiceState,
    domain_id: &str,
    claims: &OpenStackAccessTokenClaims,
) -> Result<bool, ExchangeChainError> {
    if claims.exchange_chain.is_none() {
        return Ok(!claims.amr.iter().any(|m| m == EXTERNAL_ASSERTION_AMR));
    }
    Ok(external_assertion_grant(state, domain_id, claims)
        .await?
        .is_some())
}

/// The exchanging client still exists, is enabled and holds the grant.
async fn client_may_exchange(
    state: &ServiceState,
    domain_id: &str,
    client_id: &str,
) -> Result<bool, ExchangeChainError> {
    Ok(state
        .provider
        .get_oauth2_client_provider()
        .get_by_client_id(&ExecutionContext::internal(state), client_id)
        .await
        .map_err(ExchangeChainError::new)?
        .is_some_and(|c| {
            c.enabled
                && c.deleted_at.is_none()
                && c.domain_id == domain_id
                && c.grant_types.contains(&GrantType::TokenExchange)
        }))
}

/// The live project or domain the token is scoped to, `None` when it is gone,
/// disabled or outside the issuing domain.
async fn live_scope(
    state: &ServiceState,
    domain_id: &str,
    scope: &OpenStackScope,
) -> Result<Option<ScopeInfo>, ExchangeChainError> {
    let internal = ExecutionContext::internal(state);
    let resource = state.provider.get_resource_provider();
    match scope {
        OpenStackScope::Project { project_id, .. } => {
            let Some(project) = resource
                .get_project_ref(&internal, project_id)
                .await
                .map_err(ExchangeChainError::new)?
                .filter(|p| p.enabled && p.domain_id == domain_id)
            else {
                return Ok(None);
            };
            Ok(resource
                .get_domain_ref(&internal, &project.domain_id)
                .await
                .map_err(ExchangeChainError::new)?
                .filter(|d| d.enabled)
                .map(|project_domain| ScopeInfo::Project {
                    project,
                    project_domain,
                }))
        }
        OpenStackScope::Domain {
            domain_id: scoped, ..
        } if scoped == domain_id => Ok(resource
            .get_domain_ref(&internal, scoped)
            .await
            .map_err(ExchangeChainError::new)?
            .filter(|d| d.enabled)
            .map(ScopeInfo::Domain)),
        _ => Ok(None),
    }
}

/// Whether the domain exists and is enabled.
async fn domain_live(state: &ServiceState, domain_id: &str) -> Result<bool, ExchangeChainError> {
    Ok(state
        .provider
        .get_resource_provider()
        .get_domain_ref(&ExecutionContext::internal(state), domain_id)
        .await
        .map_err(ExchangeChainError::new)?
        .is_some_and(|d| d.enabled))
}

/// What a live external assertion chain grants. Everything here is read from
/// live state; the roles of the token play no part.
pub(crate) struct ExternalGrant {
    /// The mapped user.
    pub(crate) user: VirtualUser,
    /// The project or domain the token is scoped to.
    pub(crate) scope: ScopeInfo,
    /// The roles the matched rule assigns on that scope.
    pub(crate) roles: Vec<RoleRef>,
}

/// Check the chain of an external assertion token: the client may still
/// exchange, the identity provider still owns the issuer, the ruleset is
/// unchanged, the mapped user is enabled, and the matched rule's scope and
/// roles exist. `None` when any of that fails or `claims` is not such a token.
///
/// # Errors
/// [`ExchangeChainError`] when a link cannot be looked up.
pub(crate) async fn external_assertion_grant(
    state: &ServiceState,
    domain_id: &str,
    claims: &OpenStackAccessTokenClaims,
) -> Result<Option<ExternalGrant>, ExchangeChainError> {
    let Some(ExchangeChain::ExternalAssertion {
        identity_provider_id,
        issuer,
        subject,
        matched_rule_name,
        ..
    }) = &claims.exchange_chain
    else {
        return Ok(None);
    };
    if !matches!(claims.delegation_context, DelegationContext::Plain)
        || !claims.amr.iter().any(|m| m == EXTERNAL_ASSERTION_AMR)
        || !client_may_exchange(state, domain_id, &claims.client_id).await?
    {
        return Ok(None);
    }
    let internal = ExecutionContext::internal(state);
    // The same lookup as at exchange: it skips disabled providers, and a
    // provider of this domain takes precedence over a global one.
    let idp = state
        .provider
        .get_federation_provider()
        .get_identity_provider_by_issuer(&internal, domain_id, issuer)
        .await
        .map_err(ExchangeChainError::new)?;
    if !idp.is_some_and(|idp| idp.enabled && &idp.id == identity_provider_id) {
        return Ok(None);
    }
    let mapping = state.provider.get_mapping_provider();
    let Some(ruleset) = mapping
        .get_ruleset_by_source(
            &internal,
            domain_id,
            &IdentitySource::TokenExchange {
                issuer: issuer.clone(),
            },
        )
        .await
        .map_err(ExchangeChainError::new)?
        .filter(|r| r.enabled && r.ruleset_version == claims.keystone_ruleset_version)
    else {
        return Ok(None);
    };
    let Some(user) = mapping
        .get_virtual_user(&internal, &claims.sub)
        .await
        .map_err(ExchangeChainError::new)?
        .filter(|u| {
            u.enabled && u.mapping_id == ruleset.mapping_id && &u.unique_workload_id == subject
        })
    else {
        return Ok(None);
    };
    if let Some(user_domain_id) = &user.domain_id
        && !domain_live(state, user_domain_id).await?
    {
        return Ok(None);
    }
    // Exchange requires exactly one authorization of the matched rule.
    let Some(rule) = ruleset.rules.iter().find(|r| &r.name == matched_rule_name) else {
        return Ok(None);
    };
    let assigned = match (
        rule.authorizations.as_slice(),
        &claims.openstack_context.scope,
    ) {
        (
            [
                Authorization::Project {
                    project_id, roles, ..
                },
            ],
            OpenStackScope::Project {
                project_id: scoped, ..
            },
        ) if project_id == scoped => roles,
        (
            [
                Authorization::Domain {
                    domain_id: assigned_domain,
                    roles,
                },
            ],
            OpenStackScope::Domain {
                domain_id: scoped, ..
            },
        ) if assigned_domain == scoped => roles,
        _ => return Ok(None),
    };
    // Policies match on role names, so take them from the live roles. A role
    // can be deleted underneath an unchanged ruleset.
    let role_provider = state.provider.get_role_provider();
    let mut roles = Vec::with_capacity(assigned.len());
    for role in assigned {
        let Some(role) = role_provider
            .get_role(&internal, &role.id)
            .await
            .map_err(ExchangeChainError::new)?
        else {
            return Ok(None);
        };
        roles.push(RoleRef {
            id: role.id,
            name: Some(role.name),
            domain_id: role.domain_id,
        });
    }
    Ok(
        live_scope(state, domain_id, &claims.openstack_context.scope)
            .await?
            .map(|scope| ExternalGrant { user, scope, roles }),
    )
}

#[cfg(test)]
#[path = "exchange_chain/tests.rs"]
pub(crate) mod tests;
