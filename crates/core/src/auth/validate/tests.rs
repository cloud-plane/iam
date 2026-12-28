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

use std::collections::HashMap;

use openstack_keystone_core_types::auth::{
    AuthenticationContext, ScopeInfo, SecurityContextTestingBuilder,
};

use crate::auth::tests::{
    make_project_scope, make_service_grant, make_service_grant_ctx, make_user_identity,
    service_grant_state, wasm_plugin_config, wasm_plugin_token,
};
use crate::tests::get_mocked_state;

use crate::auth::*;

#[tokio::test]
async fn test_wasm_plugin_stale_token_is_rejected() {
    let valid_since = Utc::now();
    let issued_at = valid_since - chrono::TimeDelta::seconds(60);

    let state = get_mocked_state(Some(wasm_plugin_config("p", Some(valid_since))), None).await;

    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::WasmPlugin {
            plugin_name: "p".to_string(),
            claims: HashMap::new(),
            token: None,
        })
        .principal(make_user_identity("uid"))
        .token(wasm_plugin_token("p", issued_at))
        .build();

    let result = ValidatedSecurityContext::new_for_scope(ctx, ScopeInfo::Unscoped, &state).await;
    assert!(matches!(
        result,
        Err(AuthenticationError::PluginVersionMismatch(ref name)) if name == "p"
    ));
}

#[tokio::test]
async fn test_wasm_plugin_fresh_token_after_cutoff_is_accepted() {
    let valid_since = Utc::now();
    let issued_at = valid_since + chrono::TimeDelta::seconds(60);

    let state = get_mocked_state(Some(wasm_plugin_config("p", Some(valid_since))), None).await;

    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::WasmPlugin {
            plugin_name: "p".to_string(),
            claims: HashMap::new(),
            token: None,
        })
        .principal(make_user_identity("uid"))
        .token(wasm_plugin_token("p", issued_at))
        .build();

    let result = ValidatedSecurityContext::new_for_scope(ctx, ScopeInfo::Unscoped, &state).await;
    assert!(result.is_ok());
}

// Boundary case: `issued_at == valid_since` must be accepted (the check
// is `issued_at < valid_since`, not `<=`). Catches `<` -> `<=`.
#[tokio::test]
async fn test_wasm_plugin_token_issued_exactly_at_cutoff_is_accepted() {
    let valid_since = Utc::now();

    let state = get_mocked_state(Some(wasm_plugin_config("p", Some(valid_since))), None).await;

    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::WasmPlugin {
            plugin_name: "p".to_string(),
            claims: HashMap::new(),
            token: None,
        })
        .principal(make_user_identity("uid"))
        .token(wasm_plugin_token("p", valid_since))
        .build();

    let result = ValidatedSecurityContext::new_for_scope(ctx, ScopeInfo::Unscoped, &state).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_wasm_plugin_fresh_mint_ignores_valid_since() {
    // No `.token(..)` set - mirrors a brand-new mint, where
    // `ctx.token()` is `None` (`SecurityContext::token`'s doc comment).
    // A past `valid_since` must never reject a login that hasn't
    // produced a token yet.
    let valid_since = Utc::now();
    let state = get_mocked_state(Some(wasm_plugin_config("p", Some(valid_since))), None).await;

    let ctx = SecurityContextTestingBuilder::default()
        .authentication_context(AuthenticationContext::WasmPlugin {
            plugin_name: "p".to_string(),
            claims: HashMap::new(),
            token: None,
        })
        .principal(make_user_identity("uid"))
        .build();

    let result = ValidatedSecurityContext::new_for_scope(ctx, ScopeInfo::Unscoped, &state).await;
    assert!(result.is_ok());
}

#[tokio::test]
async fn test_service_grant_disabled_or_expired_rejected() {
    let state = service_grant_state(&["member"]).await;
    let mut disabled = make_service_grant("uid", "pid", &["member"]);
    disabled.enabled = false;
    let mut expired = make_service_grant("uid", "pid", &["member"]);
    expired.expires_at = Some(chrono::Utc::now() - chrono::Duration::seconds(1));
    for grant in [disabled, expired] {
        assert!(matches!(
            ValidatedSecurityContext::new_for_scope(
                make_service_grant_ctx(grant),
                make_project_scope("pid"),
                &state
            )
            .await,
            Err(AuthenticationError::ServiceGrantDisabled(_))
        ));
    }
}

#[tokio::test]
async fn test_service_grant_grantor_mismatch_rejected() {
    let state = service_grant_state(&["member"]).await;
    let ctx = make_service_grant_ctx(make_service_grant("someone-else", "pid", &["member"]));
    assert!(matches!(
        ValidatedSecurityContext::new_for_scope(ctx, make_project_scope("pid"), &state).await,
        Err(AuthenticationError::AuthzPrincipalMismatch)
    ));
}
