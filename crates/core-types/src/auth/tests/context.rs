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
fn test_authn_validate_no_user() {
    let authn = UserIdentityInfoBuilder::default()
        .user_id("uid")
        .build()
        .unwrap();
    assert!(authn.validate().is_err());
}

#[test]
fn test_authn_validate_user_disabled() {
    let authn = make_disabled_user("uid");
    if let Err(AuthenticationError::UserDisabled(uid_err)) = authn.validate() {
        assert_eq!("uid", uid_err);
    } else {
        panic!("should fail for disabled user");
    }
}

#[test]
fn test_authn_validate_user_mismatch() {
    let authn = UserIdentityInfoBuilder::default()
        .user_id("uid1")
        .user(make_user("uid2", false))
        .build()
        .unwrap();
    if let Err(AuthenticationError::Unauthorized) = authn.validate() {
    } else {
        panic!("should fail when user_id != user.id");
    }
}

#[test]
fn test_fully_resolved_none_authorization() {
    let ctx = make_password_context(make_principal("uid"));
    assert!(matches!(
        ctx.fully_resolved(),
        Err(AuthenticationError::SecurityContextNotResolved)
    ));
}

#[test]
fn test_fully_resolved_unscoped_none_roles() {
    let ctx = make_auth_result_unscoped(make_principal("uid"), None);
    assert!(ctx.fully_resolved().is_ok());
}

#[test]
fn test_fully_resolved_unscoped_empty_roles() {
    let ctx = make_auth_result_unscoped(make_principal("uid"), Some(vec![]));
    assert!(ctx.fully_resolved().is_ok());
}

#[test]
fn test_fully_resolved_scoped_with_roles() {
    let ctx = make_auth_result_project(
        make_principal("uid"),
        make_project(),
        Some(vec![admin_role()]),
    );
    assert!(ctx.fully_resolved().is_ok());
}

#[test]
fn test_fully_resolved_system_with_roles() {
    let ctx = make_auth_result_system(make_principal("uid"), Some(vec![admin_role()]));
    assert!(ctx.fully_resolved().is_ok());
}

#[test]
fn test_fully_resolved_domain_with_roles() {
    let ctx = make_auth_result_domain(make_principal("uid"), Some(vec![admin_role()]));
    assert!(ctx.fully_resolved().is_ok());
}

// --- Trust scope in fully_resolved() ---

#[test]
fn test_fully_resolved_trust_with_roles() {
    let ctx = make_trust_with_roles(Some(vec![admin_role()]));
    assert!(ctx.fully_resolved().is_ok());
}

#[test]
fn test_fully_resolved_scoped_without_roles() {
    for roles in [None, Some(vec![])] {
        for ctx in [
            make_auth_result_project(make_principal("uid"), make_project(), roles.clone()),
            make_auth_result_domain(make_principal("uid"), roles.clone()),
            make_auth_result_system(make_principal("uid"), roles.clone()),
            make_trust_with_roles(roles.clone()),
        ] {
            assert!(
                matches!(
                    ctx.fully_resolved(),
                    Err(AuthenticationError::SecurityContextNotResolved)
                ),
                "scope {:?} with roles {roles:?}",
                ctx.authorization().map(|a| &a.scope)
            );
        }
    }
}

/// The admin interface does not depend on role assignments.
#[test]
fn test_fully_resolved_admin_scoped_without_roles() {
    let mut ctx = make_auth_result_system(make_principal("uid"), None);
    ctx.set_is_admin();
    assert!(ctx.fully_resolved().is_ok());
}

#[test]
fn test_is_expired_no_expiry() {
    let ctx = make_password_context(make_principal("uid"));
    assert_eq!(ctx.expires_at(), None);
    assert!(!ctx.is_expired());
}

// --- SecurityContext::expires_at() getter ---

/// Exercises the public `expires_at()` accessor itself (as opposed to
/// the private field), which none of the `is_expired()` tests above
/// do since `is_expired()` reads the field directly.
#[test]
fn test_expires_at_getter_reflects_the_field() {
    let expires = Utc::now() + Duration::hours(1);
    let ctx = SecurityContext::try_from(
        AuthenticationResultBuilder::default()
            .context(AuthenticationContext::Password)
            .principal(make_principal("uid"))
            .expires_at(expires)
            .build()
            .unwrap(),
    )
    .unwrap();
    assert_eq!(ctx.expires_at(), Some(expires));
}

// --- SecurityContext::set_token_restriction() ---

#[test]
fn test_set_token_restriction_is_readable_via_getter() {
    let mut ctx = SecurityContext::test_build()
        .authentication_context(AuthenticationContext::Password)
        .principal(make_principal("uid"))
        .build();
    assert!(ctx.token_restriction().is_none());
    ctx.set_token_restriction(make_token_restriction("pid"));
    assert_eq!(
        ctx.token_restriction().map(|tr| tr.project_id.as_deref()),
        Some(Some("pid"))
    );
}

#[test]
fn test_service_grant_validate_checks_grantor() {
    assert!(make_service_grant_ctx("uid", "pid").validate().is_ok());
    assert!(matches!(
        make_service_grant_ctx("someone-else", "pid").validate(),
        Err(AuthenticationError::AuthzPrincipalMismatch)
    ));
}
