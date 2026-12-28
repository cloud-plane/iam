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

use super::*;

#[test]
fn test_try_from_auth_to_security_context() {
    let ctx = make_auth_result_project(
        make_principal("uid"),
        make_project(),
        Some(vec![admin_role()]),
    );
    assert!(matches!(
        ctx.authentication_context(),
        AuthenticationContext::Password
    ));
    assert!(matches!(ctx.principal().identity, IdentityInfo::User(_)));
    let authz_scope_match = if let Some(AuthzInfo { scope, .. }) = ctx.authorization()
        && let ScopeInfo::Project { project, .. } = scope
    {
        project.id == "pid"
    } else {
        false
    };
    assert!(authz_scope_match);
}

#[test]
fn test_try_from_auth_unscoped_to_security_context() {
    let ctx = make_auth_result_unscoped(make_principal("uid"), None);
    assert!(matches!(
        ctx.authorization(),
        Some(AuthzInfo {
            scope: ScopeInfo::Unscoped,
            ..
        })
    ));
}

// --- MFA: TryFrom<Vec<AuthenticationResult>> ---

#[test]
fn test_mfa_principal_mismatch() {
    let auth1 = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::Password)
        .principal(make_principal("uid1"))
        .build()
        .unwrap();
    let auth2 = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::Password)
        .principal(make_principal("uid2"))
        .build()
        .unwrap();
    assert!(matches!(
        SecurityContext::try_from(vec![auth1, auth2]),
        Err(AuthenticationError::AuthnPrincipalMismatch)
    ));
}

#[test]
fn test_mfa_authz_propagated_from_second() {
    let auth1 = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::Password)
        .principal(make_principal("uid"))
        .build()
        .unwrap();
    let auth2 = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::Password)
        .principal(make_principal("uid"))
        .authorization(AuthzInfo {
            scope: ScopeInfo::Unscoped,
            roles: Some(vec![admin_role()]),
        })
        .build()
        .unwrap();
    let ctx = SecurityContext::try_from(vec![auth1, auth2]).unwrap();
    assert!(matches!(
        ctx.authorization(),
        Some(AuthzInfo {
            scope: ScopeInfo::Unscoped,
            ..
        })
    ));
    assert!(ctx.authorization().unwrap().roles.is_some());
}

#[test]
fn test_mfa_token_audit_ids_extended() {
    use crate::token::FernetToken;

    let payload1 = UnscopedPayloadBuilder::default()
        .user_id("uid")
        .audit_ids(vec!["parent1".to_string()].into_iter())
        .methods(vec!["token".to_string()].into_iter())
        .expires_at(Utc::now())
        .build()
        .unwrap();
    let token1 = FernetToken::Unscoped(payload1);
    let auth1 = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::Token(Arc::new(token1)))
        .principal(make_principal("uid"))
        .build()
        .unwrap();

    let payload2 = UnscopedPayloadBuilder::default()
        .user_id("uid")
        .audit_ids(vec!["parent2".to_string(), "parent3".to_string()].into_iter())
        .methods(vec!["token".to_string()].into_iter())
        .expires_at(Utc::now())
        .build()
        .unwrap();
    let token2 = FernetToken::Unscoped(payload2);
    let auth2 = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::Token(Arc::new(token2)))
        .principal(make_principal("uid"))
        .authorization(AuthzInfo {
            scope: ScopeInfo::Unscoped,
            roles: None,
        })
        .build()
        .unwrap();
    let ctx = SecurityContext::try_from(vec![auth1, auth2]).unwrap();
    // Only the root (last audit id) of each parent chain is carried forward.
    assert!(ctx.audit_ids().iter().any(|s| s == "parent1"));
    assert!(!ctx.audit_ids().iter().any(|s| s == "parent2"));
    assert!(ctx.audit_ids().iter().any(|s| s == "parent3"));
}

#[test]
fn test_mfa_auth_methods_aggregated() {
    let auth1 = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::Password)
        .principal(make_principal("uid"))
        .build()
        .unwrap();
    let _oidc = OidcContextBuilder::default()
        .idp_id("idp")
        .protocol_id("protocol")
        .build()
        .unwrap();
    let auth2 = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::Oidc {
            oidc: OidcContextBuilder::default()
                .idp_id("idp")
                .protocol_id("protocol")
                .build()
                .unwrap(),
            token: None,
        })
        .principal(make_principal("uid"))
        .build()
        .unwrap();
    let ctx = SecurityContext::try_from(vec![auth1, auth2]).unwrap();
    assert!(ctx.auth_methods().contains("password"));
    assert!(ctx.auth_methods().contains("openid"));
}

#[test]
fn test_mfa_expiry_latest_wins() {
    let base = Utc::now();
    let earlier = base + Duration::hours(1);
    let later = base + Duration::hours(2);
    let auth1 = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::Password)
        .principal(make_principal("uid"))
        .expires_at(earlier)
        .build()
        .unwrap();
    let auth2 = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::Password)
        .principal(make_principal("uid"))
        .expires_at(later)
        .build()
        .unwrap();
    let ctx = SecurityContext::try_from(vec![auth1, auth2]).unwrap();
    assert_eq!(ctx.expires_at(), Some(later));
}

// --- FernetToken audit_ids propagation ---

#[test]
fn test_token_ctx_audit_ids_propagated() {
    let ctx = make_token_ctx(make_principal("uid"));
    // The fresh audit id and the root of the parent chain, as in Python.
    assert_eq!(ctx.audit_ids().len(), 2);
    assert!(!ctx.audit_ids().iter().any(|s| s == "parent1"));
    assert_eq!(ctx.audit_ids().last().map(String::as_str), Some("parent2"));
}

#[test]
fn test_token_ctx_methods_include_token() {
    let ctx = make_token_ctx(make_principal("uid"));
    assert!(ctx.auth_methods().contains("password"));
    assert!(ctx.auth_methods().contains("token"));
}

// --- Trust scope ---

#[test]
fn test_trust_no_project_created() {
    let trust = make_trust_no_project();
    assert_eq!(trust.id, "trust_id");
    assert_eq!(trust.trustor_user_id, "trustor");
    assert_eq!(trust.trustee_user_id, "trustee");
}

// --- SecurityContext::is_expired() ---

#[test]
fn test_is_expired_expiry_propagated_from_result() {
    let expires = Utc::now() + Duration::hours(1);
    let auth = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::Password)
        .principal(make_principal("uid"))
        .expires_at(expires)
        .build()
        .unwrap();
    let ctx = SecurityContext::try_from(auth).unwrap();
    assert_eq!(ctx.expires_at(), Some(expires));
    assert!(!ctx.is_expired());
}

// --- TryFrom<AuthenticationResult> single conversion ---

#[test]
fn test_try_from_single_auth_result_audit_id() {
    let auth = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::Password)
        .principal(make_principal("uid"))
        .build()
        .unwrap();
    let ctx = SecurityContext::try_from(auth).unwrap();
    assert_eq!(ctx.audit_ids().len(), 1);
    assert!(ctx.auth_methods().contains("password"));
    assert!(matches!(
        ctx.authentication_context(),
        AuthenticationContext::Password
    ));
}

#[test]
fn test_try_from_single_auth_result_token_audit_ids() {
    let payload = UnscopedPayloadBuilder::default()
        .user_id("uid")
        .audit_ids(vec!["parent1".to_string(), "parent2".to_string()].into_iter())
        .methods(vec!["password".to_string()].into_iter())
        .expires_at(Utc::now())
        .build()
        .unwrap();
    let token = FernetToken::Unscoped(payload);
    let auth = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::Token(Arc::new(token)))
        .principal(make_principal("uid"))
        .build()
        .unwrap();
    let ctx = SecurityContext::try_from(auth).unwrap();
    // The fresh audit id plus the root of the parent chain (its last id).
    assert_eq!(ctx.audit_ids().len(), 2);
    assert!(!ctx.audit_ids().iter().any(|s| s == "parent1"));
    assert_eq!(ctx.audit_ids().last().map(String::as_str), Some("parent2"));
}

#[test]
fn test_rescope_chain_does_not_grow() {
    // Rescoping a rescoped token must keep the chain at [current, root].
    let mut parent_ids = vec!["root".to_string()];
    for _ in 0..40 {
        let payload = UnscopedPayloadBuilder::default()
            .user_id("uid")
            .audit_ids(parent_ids.clone().into_iter())
            .methods(vec!["token".to_string()].into_iter())
            .expires_at(Utc::now())
            .build()
            .unwrap();
        let auth = AuthenticationResultBuilder::default()
            .context(AuthenticationContext::Token(Arc::new(
                FernetToken::Unscoped(payload),
            )))
            .principal(make_principal("uid"))
            .build()
            .unwrap();
        let ctx = SecurityContext::try_from(auth).unwrap();
        assert_eq!(ctx.audit_ids().len(), 2);
        assert_eq!(ctx.audit_ids().last().map(String::as_str), Some("root"));
        parent_ids = ctx.audit_ids().to_vec();
    }
}
