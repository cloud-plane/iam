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
fn test_identity_validate_user() {
    let user = IdentityInfo::User(make_enabled_user("uid"));
    assert!(user.validate().is_ok());
}

#[test]
fn test_identity_validate_user_disabled() {
    let user = IdentityInfo::User(make_disabled_user("uid"));
    if let Err(AuthenticationError::UserDisabled(_)) = user.validate() {
    } else {
        panic!("should fail for disabled user");
    }
}

#[test]
fn test_identity_validate_principal() {
    let principal = IdentityInfo::Principal(
        PrincipalIdentityInfoBuilder::default()
            .id("p1")
            .issuer("https://my.spiffe.id")
            .domain(make_domain())
            .build()
            .unwrap(),
    );
    assert!(principal.validate().is_ok());
}

#[test]
fn test_identity_validate_principal_missing_domain() {
    let principal = IdentityInfo::Principal(
        PrincipalIdentityInfoBuilder::default()
            .id("p1")
            .issuer("https://my.spiffe.id")
            .build()
            .unwrap(),
    );
    assert!(principal.validate().is_ok());
}

#[test]
fn test_identity_validate_principal_disabled_domain() {
    let principal = IdentityInfo::Principal(
        PrincipalIdentityInfoBuilder::default()
            .id("p1")
            .issuer("https://my.spiffe.id")
            .domain(make_disabled_domain())
            .build()
            .unwrap(),
    );
    assert!(matches!(
        principal.validate(),
        Err(AuthenticationError::DomainDisabled(_))
    ));
}

// --- UserIdentityInfo::validate() user_id length boundary ---

/// A 64-character `user_id` is exactly at the boundary and must be
/// accepted. Distinguishes the `>` length check from a `>=` mutant,
/// which would reject this same input.
#[test]
fn test_user_identity_validate_user_id_64_chars_is_valid() {
    let uid = "a".repeat(64);
    let user = make_enabled_user(&uid);
    assert!(user.validate().is_ok());
}

/// A 65-character `user_id` must be rejected. Distinguishes the `>`
/// length check from a `==` mutant, which would only reject a
/// length of exactly 64.
#[test]
fn test_user_identity_validate_user_id_65_chars_is_invalid() {
    let uid = "a".repeat(65);
    let user = make_enabled_user(&uid);
    assert!(matches!(
        user.validate(),
        Err(AuthenticationError::Validation(_))
    ));
}

/// An empty `user_id` must be rejected. Distinguishes the `||`
/// combining the empty-check and the length-check from an `&&`
/// mutant, under which an empty (and therefore short) `user_id`
/// would never satisfy both sides and would slip through.
#[test]
fn test_user_identity_validate_empty_user_id_is_invalid() {
    let user = make_enabled_user("");
    assert!(matches!(
        user.validate(),
        Err(AuthenticationError::Validation(_))
    ));
}

// --- PrincipalInfo::domain_id() / validate() ---

#[test]
fn test_principal_info_domain_id_reflects_user_domain() {
    let principal = make_principal("uid");
    assert_eq!(principal.domain_id().as_deref(), Some("did"));
}

/// `PrincipalInfo::validate` is a thin delegation to
/// `IdentityInfo::validate`; assert it actually propagates failure
/// rather than only exercising the identity variant directly.
#[test]
fn test_principal_info_validate_propagates_disabled_user() {
    let principal = PrincipalInfo {
        identity: IdentityInfo::User(make_disabled_user("uid")),
    };
    assert!(matches!(
        principal.validate(),
        Err(AuthenticationError::UserDisabled(_))
    ));
}

// --- SecurityContext::validate() principal mismatch arms ---

#[test]
fn test_validate_appcred_principal_mismatch() {
    let appcred = make_app_cred("other_user");
    let ctx = make_auth_ctx_with_scope(
        AuthenticationContext::ApplicationCredential {
            application_credential: appcred,
            token: None,
        },
        make_principal("uid"),
    );
    assert!(matches!(
        ctx.validate(),
        Err(AuthenticationError::AuthzPrincipalMismatch)
    ));
}

#[test]
fn test_validate_appcred_principal_match() {
    let appcred = make_app_cred("uid");
    let ctx = make_auth_ctx_with_scope(
        AuthenticationContext::ApplicationCredential {
            application_credential: appcred,
            token: None,
        },
        make_principal("uid"),
    );
    assert!(ctx.validate().is_ok());
}

#[test]
fn test_validate_trust_principal_mismatch() {
    let trust = make_trust("other_user");
    let ctx = make_auth_ctx_with_scope(
        AuthenticationContext::Trust { trust, token: None },
        make_principal("uid"),
    );
    assert!(matches!(
        ctx.validate(),
        Err(AuthenticationError::AuthzPrincipalMismatch)
    ));
}

#[test]
fn test_validate_trust_principal_match() {
    let trust = make_trust("uid");
    let ctx = make_auth_ctx_with_scope(
        AuthenticationContext::Trust { trust, token: None },
        make_principal("uid"),
    );
    assert!(ctx.validate().is_ok());
}

// --- HV-08: PrincipalIdentityInfo empty id/issuer ---

#[test]
fn test_principal_empty_id_fails_validate() {
    let principal = PrincipalIdentityInfoBuilder::default()
        .id("")
        .issuer("https://my.spiffe.id")
        .build()
        .unwrap();
    assert!(principal.validate().is_err());
}

#[test]
fn test_principal_empty_issuer_fails_validate() {
    let principal = PrincipalIdentityInfoBuilder::default()
        .id("p1")
        .issuer("")
        .build()
        .unwrap();
    assert!(principal.validate().is_err());
}

// --- PrincipalInfo::get_user_id() Principal variant (UUIDv5) ---

#[test]
fn test_get_user_id_regular_user() {
    let principal = make_principal("uid");
    assert_eq!(principal.get_user_id(), "uid");
}

#[test]
fn test_get_user_id_principal_uuid_v5() {
    let identity = IdentityInfo::Principal(
        PrincipalIdentityInfoBuilder::default()
            .id("spiffe://trust_domain/ns/sa")
            .issuer("https://my.spiffe.id")
            .build()
            .unwrap(),
    );
    let principal = PrincipalInfo { identity };
    let uid = principal.get_user_id();
    let expected = Uuid::new_v5(&NAMESPACE_UUID, b"spiffe://trust_domain/ns/sa")
        .simple()
        .to_string();
    assert_eq!(uid, expected);
}
