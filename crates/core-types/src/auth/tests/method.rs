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

// --- AuthenticationContext::methods() ---

#[test]
fn test_methods_application_credential() {
    let m = AuthenticationContext::ApplicationCredential {
        application_credential: make_app_cred("uid"),
        token: None,
    }
    .methods();
    assert_eq!(
        m,
        HashSet::from_iter(vec!["application_credential".to_string()])
    );
}

#[test]
fn test_methods_oidc() {
    let oidc = OidcContextBuilder::default()
        .idp_id("idp")
        .protocol_id("protocol")
        .build()
        .unwrap();
    let m = AuthenticationContext::Oidc { oidc, token: None }.methods();
    assert_eq!(m, HashSet::from_iter(vec!["openid".to_string()]));
}

#[test]
fn test_methods_k8s() {
    let k8s = K8sContextBuilder::default()
        .token_restriction_id("tr")
        .build()
        .unwrap();
    let m = AuthenticationContext::K8s(k8s).methods();
    assert_eq!(m, HashSet::from_iter(vec!["mapped".to_string()]));
}

#[test]
fn test_methods_password() {
    let m = AuthenticationContext::Password.methods();
    assert_eq!(m, HashSet::from_iter(vec!["password".to_string()]));
}

#[test]
fn test_methods_trust() {
    let trust = make_trust_no_project();
    let m = AuthenticationContext::Trust { trust, token: None }.methods();
    assert_eq!(m, HashSet::from_iter(vec!["trust".to_string()]));
}

#[test]
fn test_methods_webauthn() {
    let m = AuthenticationContext::WebauthN.methods();
    assert_eq!(m, HashSet::from_iter(vec!["x509".to_string()]));
}

#[test]
fn test_methods_token_chain() {
    let payload = UnscopedPayloadBuilder::default()
        .user_id("uid")
        .audit_ids(vec!["parent".to_string()].into_iter())
        .methods(vec!["password".to_string()].into_iter())
        .expires_at(Utc::now())
        .build()
        .unwrap();
    let token = FernetToken::Unscoped(payload);
    let m = AuthenticationContext::Token(Arc::new(token)).methods();
    assert!(m.contains("password"));
    assert!(m.contains("token"));
}

#[test]
fn test_is_delegated_direct_application_credential() {
    let ctx = AuthenticationContext::ApplicationCredential {
        application_credential: make_app_cred("uid"),
        token: None,
    };
    assert!(ctx.is_delegated());
}

#[test]
fn test_is_delegated_direct_trust() {
    let ctx = AuthenticationContext::Trust {
        trust: make_trust("uid"),
        token: None,
    };
    assert!(ctx.is_delegated());
}

#[test]
fn test_is_delegated_rescoped_token_carries_trust_method() {
    // matches!(..) is false here (this is a Token variant), so only the
    // methods()-based OR branch can make this true. Catches `||` -> `&&`
    // and matches!-branch deletion mutants.
    let ctx = make_token_with_methods(vec!["trust"]);
    assert!(ctx.is_delegated());
}

#[test]
fn test_is_delegated_rescoped_token_carries_app_cred_method() {
    let ctx = make_token_with_methods(vec!["application_credential"]);
    assert!(ctx.is_delegated());
}

#[test]
fn test_is_delegated_rescoped_token_non_delegated_methods() {
    let ctx = make_token_with_methods(vec!["password", "token"]);
    assert!(!ctx.is_delegated());
}

#[test]
fn test_is_delegated_password_is_false() {
    assert!(!AuthenticationContext::Password.is_delegated());
}

#[test]
fn test_is_delegated_webauthn_is_false() {
    assert!(!AuthenticationContext::WebauthN.is_delegated());
}

#[test]
fn test_service_delegation_methods_and_delegation_flag() {
    let grant = AuthenticationContext::ServiceGrant {
        grant: make_service_grant("uid", "pid"),
        actor: make_actor(),
    };
    assert!(grant.is_delegated());
    assert_eq!(grant.auth_type(), "service_grant");
    assert!(grant.methods().contains("service_grant"));
    // A re-scoped token carrying the method stays delegated.
    assert!(make_token_with_methods(vec!["service_grant"]).is_delegated());

    let client = AuthenticationContext::ServiceClient {
        actor: make_actor(),
    };
    assert!(!client.is_delegated());
    assert_eq!(client.auth_type(), "service_client");
}

#[test]
fn test_on_behalf_of_acts_for_a_user() {
    let ctx = on_behalf_of_ctx(
        make_on_behalf_of(None, &["password"]),
        make_workload_principal(),
    );
    assert!(matches!(
        ctx.validate(),
        Err(AuthenticationError::AuthzPrincipalMismatch)
    ));
}

#[test]
fn test_on_behalf_of_methods_are_a_union() {
    // Re-exchanging carries `on_behalf_of` once, never one per hop.
    let ctx = make_on_behalf_of(None, &["password", "on_behalf_of"]);
    let methods = ctx.methods();
    assert_eq!(methods.len(), 2);
    assert!(methods.contains("password") && methods.contains("on_behalf_of"));
    assert_eq!(ctx.auth_type(), "on_behalf_of");
}

#[test]
fn test_on_behalf_of_is_always_delegated() {
    assert!(make_on_behalf_of(None, &["password"]).is_delegated());
    assert!(make_on_behalf_of(Some("pid"), &["application_credential"]).is_delegated());
}
