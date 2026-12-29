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
//! Per-authentication-method validation.

use chrono::{DateTime, Utc};
use openstack_keystone_core_types::application_credential::ApplicationCredential;
use openstack_keystone_core_types::service_grant::ServiceGrant;
use openstack_keystone_core_types::token::FernetToken;

use crate::auth::{AuthenticationContext, AuthenticationError, ScopeInfo, SecurityContext};
use crate::keystone::ServiceState;

mod mapping;
mod trust;

/// Checks that need service state or the clock, one arm per authentication
/// method. A `mapping` context also gets its authorization hydrated here.
///
/// The match is exhaustive on purpose: a new method has to state its checks.
pub(super) async fn validate_authentication(
    state: &ServiceState,
    ctx: &mut SecurityContext,
    requested: Option<ScopeInfo>,
    now: DateTime<Utc>,
) -> Result<(), AuthenticationError> {
    match &ctx.authentication_context() {
        AuthenticationContext::Admin => {}
        AuthenticationContext::ApplicationCredential {
            application_credential,
            ..
        } => validate_application_credential(ctx, application_credential)?,
        AuthenticationContext::Ec2Credential => {}
        AuthenticationContext::K8s(..) => {}
        AuthenticationContext::Mapping(mc) => {
            mapping::check_plugin_binding(state, ctx, &mc.mapping_id).await?;
            // Owned copies: hydration mutates the context `mc` borrows from.
            let virtual_user_id = mc.virtual_user_id.clone();
            let is_system = mc.is_system;
            mapping::hydrate_authorization(state, ctx, virtual_user_id, is_system, requested)
                .await?;
        }
        // Whether the client, user and domain behind the token still
        // hold is checked by the access-bearer authentication, the only
        // producer of this context.
        AuthenticationContext::OAuth2AccessToken { .. } => {}
        AuthenticationContext::Oidc { .. } => {}
        // ADR 0036 §6.3: the operation lifetime and the root token's
        // revocation are checked by the exchange, which is the only
        // producer of this context.
        AuthenticationContext::OnBehalfOf { .. } => {}
        AuthenticationContext::Password => {}
        AuthenticationContext::Totp => {}
        AuthenticationContext::Trust { trust, .. } => {
            trust::validate_trust(state, ctx, trust).await?
        }
        AuthenticationContext::Token(..) => {}
        AuthenticationContext::ServiceGrant { grant, .. } => {
            validate_service_grant(ctx, grant, now)?
        }
        AuthenticationContext::ServiceClient { .. } => {}
        AuthenticationContext::WasmPlugin { plugin_name, .. } => {
            validate_wasm_plugin(state, ctx, plugin_name).await?
        }
        AuthenticationContext::WebauthN => {}
    }
    Ok(())
}

fn validate_application_credential(
    ctx: &SecurityContext,
    application_credential: &ApplicationCredential,
) -> Result<(), AuthenticationError> {
    if application_credential.user_id != ctx.principal().get_user_id() {
        return Err(AuthenticationError::AuthzPrincipalMismatch);
    }

    if application_credential
        .expires_at
        .is_some_and(|expiry| expiry < Utc::now())
    {
        return Err(AuthenticationError::AuthApplicationCredentialExpired);
    }
    Ok(())
}

// The `resolved_identity` handle a dynamic auth plugin
// presented is already verified once, at dispatch time, in
// `crate::auth_plugin_auth::authenticate_via_wasm_plugin`
// (ADR 0025 §4 "Identity Binding") - by the time an
// `AuthenticationContext::WasmPlugin` exists here, the real
// user is already resolved and the handle itself was never
// carried into this context (it expires with that invocation).
//
// What *is* re-checked here is plugin version binding (ADR
// 0025 §4 "Plugin Version Binding"): `ctx.token()` is only
// `Some` when re-verifying an already-minted token (it is
// `None` during a fresh mint, per `SecurityContext::token`'s
// doc comment), so this never rejects a brand-new login. On
// reuse, if the operator has since bumped `valid_since` for
// this plugin (normally alongside a `sha256` bump) past the
// token's `issued_at`, the token is stale and rejected -
// forcing re-authentication against the current plugin logic.
//
// Defense-in-depth only: the real, always-reachable enforcement
// point for an already-minted `WasmPlugin` token is
// `TokenService::validate_to_context_impl`
// (`crates/core/src/token/service.rs`), which checks the
// token's `methods` against configured plugins directly - the
// context re-verification path there reconstructs an ordinary
// `AuthenticationContext::Token`, not `WasmPlugin`, so this arm
// is never actually exercised by token re-verification today.
// It stays in place in case a future change threads `WasmPlugin`
// back through re-verification.
async fn validate_wasm_plugin(
    state: &ServiceState,
    ctx: &SecurityContext,
    plugin_name: &str,
) -> Result<(), AuthenticationError> {
    match ctx.token() {
        Some(token) => check_plugin_valid_since(state, plugin_name, token).await,
        None => Ok(()),
    }
}

/// Reject a token issued before the plugin's `valid_since` (ADR 0025 §4
/// "Plugin Version Binding").
async fn check_plugin_valid_since(
    state: &ServiceState,
    plugin_name: &str,
    token: &FernetToken,
) -> Result<(), AuthenticationError> {
    let cfg = state.config_manager.config.read().await;
    if let Some(valid_since) = cfg.auth_plugin.get(plugin_name).and_then(|p| p.valid_since)
        && *token.issued_at() < valid_since
    {
        return Err(AuthenticationError::PluginVersionMismatch(
            plugin_name.to_owned(),
        ));
    }
    Ok(())
}

// ADR 0036 §5: the grant must still be redeemable and act for
// the principal. Its roles are bounded in
// `calculate_effective_roles`, its scope in
// `validate_scope_boundaries`.
fn validate_service_grant(
    ctx: &SecurityContext,
    grant: &ServiceGrant,
    now: DateTime<Utc>,
) -> Result<(), AuthenticationError> {
    if grant.grantor_user_id != ctx.principal().get_user_id() {
        return Err(AuthenticationError::AuthzPrincipalMismatch);
    }
    if !grant.is_redeemable(now) {
        return Err(AuthenticationError::ServiceGrantDisabled(grant.id.clone()));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
