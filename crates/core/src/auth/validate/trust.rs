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
//! Checks of a trust-based authentication.

use openstack_keystone_core_types::identity::IdentityProviderError;
use openstack_keystone_core_types::trust::Trust;

use crate::auth::{
    AuthenticationError, ExecutionContext, IdentityInfo, IntoAuthContext, SecurityContext,
};
use crate::keystone::ServiceState;

pub(super) async fn validate_trust(
    state: &ServiceState,
    ctx: &SecurityContext,
    trust: &Trust,
) -> Result<(), AuthenticationError> {
    // Validate the trust chain
    state
        .provider
        .get_trust_provider()
        .validate_trust_delegation_chain(&ExecutionContext::internal(state), trust)
        .await
        .auth_context("validating trust delegation chain")?;

    if trust.trustee_user_id != ctx.principal().get_user_id() {
        return Err(AuthenticationError::AuthzPrincipalMismatch);
    }

    // Resolve and verify trustor user is enabled and resolves to a
    // domain that is also enabled
    let trustor = state
        .provider
        .get_identity_provider()
        .get_user(&ExecutionContext::internal(state), &trust.trustor_user_id)
        .await
        .auth_context("fetching trustor user")?
        .ok_or(IdentityProviderError::UserNotFound(
            trust.trustor_user_id.clone(),
        ))
        .auth_context("fetching trustor user")?;
    if !trustor.enabled {
        return Err(AuthenticationError::TrustorUserDisabled(
            trust.trustor_user_id.clone(),
        ));
    }

    // TODO: this hints to eventual necessity to include trustor
    // information in the Context statically.
    if let IdentityInfo::User(user) = &ctx.principal().identity {
        // The request path carries only `user_core`. When neither
        // is present, check the trustor domain (fail closed).
        let trustee_domain = user
            .user
            .as_ref()
            .map(|u| &u.domain_id)
            .or_else(|| user.user_core.as_ref().map(|c| &c.domain_id));
        if trustee_domain != Some(&trustor.domain_id) {
            let trustor_domain_enabled = state
                .provider
                .get_resource_provider()
                .get_domain_enabled(&ExecutionContext::internal(state), &trustor.domain_id)
                .await
                .auth_context("get_trustor_domain_enabled")?;
            if !trustor_domain_enabled {
                return Err(AuthenticationError::TrustorDomainDisabled);
            }
        }
    } else {
        return Err(AuthenticationError::TrustorPrincipalUseNotSupported);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
