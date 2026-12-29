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
fn test_validate_scope_boundaries_with_token_restriction() {
    let s = AllScopes::new();
    let ctx = make_auth_ctx_with_tr(
        AuthenticationContext::Password,
        make_principal("uid"),
        make_token_restriction("pid"),
    );
    assert!(matches!(
        ctx.validate_scope_boundaries(&s.domain),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
    assert!(ctx.validate_scope_boundaries(&s.project).is_ok());
    assert!(matches!(
        ctx.validate_scope_boundaries(&s.project2),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
    assert!(matches!(
        ctx.validate_scope_boundaries(&s.trust),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
    assert!(matches!(
        ctx.validate_scope_boundaries(&s.system),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
    assert!(matches!(
        ctx.validate_scope_boundaries(&s.unscoped),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
}

#[test]
fn test_validate_scope_boundaries_app_cred() {
    let s = AllScopes::new();
    let ctx = make_auth_ctx_with_scope(
        AuthenticationContext::ApplicationCredential {
            application_credential: ApplicationCredentialBuilder::default()
                .id("app_cred_id")
                .name("app_cred_name")
                .project_id("pid")
                .roles(vec![])
                .unrestricted(false)
                .user_id("uid")
                .build()
                .unwrap(),
            token: None,
        },
        make_principal("uid"),
    );
    assert!(matches!(
        ctx.validate_scope_boundaries(&s.domain),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
    assert!(ctx.validate_scope_boundaries(&s.project).is_ok());
    assert!(matches!(
        ctx.validate_scope_boundaries(&s.project2),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
    assert!(matches!(
        ctx.validate_scope_boundaries(&s.trust),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
    assert!(matches!(
        ctx.validate_scope_boundaries(&s.system),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
    assert!(matches!(
        ctx.validate_scope_boundaries(&s.unscoped),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
}

#[test]
fn test_validate_scope_boundaries_oidc() {
    let s = AllScopes::new();
    let ctx = make_auth_ctx_with_scope(
        AuthenticationContext::Oidc {
            oidc: OidcContextBuilder::default()
                .idp_id("idp")
                .protocol_id("protocol")
                .build()
                .unwrap(),
            token: None,
        },
        make_principal("uid"),
    );
    assert!(ctx.validate_scope_boundaries(&s.domain).is_ok());
    assert!(ctx.validate_scope_boundaries(&s.project).is_ok());
    assert!(ctx.validate_scope_boundaries(&s.project2).is_ok());
    assert!(matches!(
        ctx.validate_scope_boundaries(&s.trust),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
    assert!(matches!(
        ctx.validate_scope_boundaries(&s.system),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
    assert!(ctx.validate_scope_boundaries(&s.unscoped).is_ok());
}

#[test]
fn test_validate_scope_boundarires_k8s() {
    let s = AllScopes::new();
    let tr = make_token_restriction("pid");
    let ctx = make_auth_ctx_with_tr(
        AuthenticationContext::K8s(
            K8sContextBuilder::default()
                .token_restriction_id(tr.id.clone())
                .build()
                .unwrap(),
        ),
        make_principal("uid"),
        tr,
    );
    assert!(matches!(
        ctx.validate_scope_boundaries(&s.domain),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
    assert!(ctx.validate_scope_boundaries(&s.project).is_ok());
    assert!(matches!(
        ctx.validate_scope_boundaries(&s.project2),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
    assert!(matches!(
        ctx.validate_scope_boundaries(&s.trust),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
    assert!(matches!(
        ctx.validate_scope_boundaries(&s.system),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
    assert!(matches!(
        ctx.validate_scope_boundaries(&s.unscoped),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
}

#[test]
fn test_validate_scope_boundaries_password() {
    let s = AllScopes::new();
    let ctx = make_password_context(make_principal("uid"));
    assert!(ctx.validate_scope_boundaries(&s.domain).is_ok());
    assert!(ctx.validate_scope_boundaries(&s.project).is_ok());
    assert!(ctx.validate_scope_boundaries(&s.project2).is_ok());
    assert!(ctx.validate_scope_boundaries(&s.trust).is_ok());
    assert!(ctx.validate_scope_boundaries(&s.system).is_ok());
    assert!(ctx.validate_scope_boundaries(&s.unscoped).is_ok());
}

#[test]
fn test_validate_scope_boundarires_trust() {
    let p = make_project();
    let p2 = make_project2();
    let d = make_domain();
    let trust = make_trust_with_project(&p.id);
    let trust_scope = ScopeInfo::TrustProject(Box::new(TrustProjectInfo {
        trust: trust.clone(),
        project: p.clone().into(),
        project_domain: make_domain(),
    }));
    let system = ScopeInfo::System("all".into());
    let unscoped = ScopeInfo::Unscoped;
    let ctx = make_auth_ctx_with_scope(
        AuthenticationContext::Trust { trust, token: None },
        make_principal("uid"),
    );
    assert!(matches!(
        ctx.validate_scope_boundaries(&ScopeInfo::Domain(d)),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
    // A plain Project scope for the trust's OWN project is legal (the
    // shape an EC2 credential minted under this trust presents at
    // redemption; roles are still bounded via
    // `calculate_effective_roles()`'s Trust-on-Project handling).
    assert!(
        ctx.validate_scope_boundaries(&ScopeInfo::Project {
            project: p.into(),
            project_domain: make_domain(),
        })
        .is_ok()
    );
    // A different project is still rejected.
    assert!(matches!(
        ctx.validate_scope_boundaries(&ScopeInfo::Project {
            project: p2.into(),
            project_domain: make_domain(),
        }),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
    assert!(matches!(
        ctx.validate_scope_boundaries(&trust_scope),
        Err(AuthenticationError::Forbidden)
    ));
    assert!(matches!(
        ctx.validate_scope_boundaries(&system),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
    assert!(matches!(
        ctx.validate_scope_boundaries(&unscoped),
        Err(AuthenticationError::ScopeNotAllowed)
    ));

    // A trust reconstructed from a *presented bearer token* (`token:
    // Some(_)`, the shape produced when decoding an actual trust-scoped
    // Fernet token for reauth/"token" auth method) must NOT be allowed to
    // reach a plain Project scope even for its own project -- a real
    // OS-Trust auth request can only ever request `OS-TRUST:trust` scope,
    // and trust tokens can never be used to mint another token. Only the
    // `token: None` shape (freshly reconstructed, e.g. `/v3/ec2tokens`
    // redemption) may legally reach Project scope, per the assertion
    // above.
    let p3 = make_project();
    let trust2 = make_trust_with_project(&p3.id);
    let bearer_token = FernetToken::Trust(
        TrustPayloadBuilder::default()
            .user_id("uid")
            .methods(["password".to_string()].into_iter())
            .expires_at(Utc::now())
            .trust_id(trust2.id.clone())
            .project_id(p3.id.clone())
            .build()
            .unwrap(),
    );
    let ctx_from_bearer_token = make_auth_ctx_with_scope(
        AuthenticationContext::Trust {
            trust: trust2,
            token: Some(Arc::new(bearer_token)),
        },
        make_principal("uid"),
    );
    assert!(matches!(
        ctx_from_bearer_token.validate_scope_boundaries(&ScopeInfo::Project {
            project: p3.into(),
            project_domain: make_domain(),
        }),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
}

#[test]
fn test_validate_scope_boundaries_webauthn() {
    let s = AllScopes::new();
    let ctx = make_auth_ctx_with_scope(AuthenticationContext::WebauthN, make_principal("uid"));
    assert!(ctx.validate_scope_boundaries(&s.domain).is_ok());
    assert!(ctx.validate_scope_boundaries(&s.project).is_ok());
    assert!(ctx.validate_scope_boundaries(&s.project2).is_ok());
    assert!(matches!(
        ctx.validate_scope_boundaries(&s.trust),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
    assert!(ctx.validate_scope_boundaries(&s.system).is_ok());
    assert!(ctx.validate_scope_boundaries(&s.unscoped).is_ok());
}

#[test]
fn test_validate_scope_boundaries_system() {
    let s = AllScopes::new();
    let ctx = make_auth_result_system(make_principal("uid"), Some(vec![admin_role()]));
    // Password auth can request any scope
    assert!(ctx.validate_scope_boundaries(&s.project).is_ok());
    assert!(ctx.validate_scope_boundaries(&s.domain).is_ok());
    assert!(ctx.validate_scope_boundaries(&s.system).is_ok());
    assert!(ctx.validate_scope_boundaries(&s.unscoped).is_ok());
}

// --- SecurityContext::set_authorization_scope() ---

#[test]
fn test_set_authorization_scope_success() {
    let mut ctx = make_password_context(make_principal("uid"));
    let scope = ScopeInfo::Project {
        project: make_project().into(),
        project_domain: make_domain(),
    };
    assert!(ctx.set_authorization_scope(scope.clone()).is_ok());
    assert!(matches!(
        ctx.authorization(),
        Some(AuthzInfo {
            scope: ScopeInfo::Project { .. },
            ..
        })
    ));
    assert!(ctx.authorization().unwrap().roles.is_none());
}

#[test]
fn test_set_authorization_scope_drops_roles_on_rescope() {
    let mut ctx = make_password_context(make_principal("uid"));
    let roles = vec![RoleRef {
        domain_id: None,
        id: "role-a".to_string(),
        name: None,
    }];
    // Pre-set authorization with roles on one scope
    ctx.set_authorization(AuthzInfo {
        roles: Some(roles.clone()),
        scope: ScopeInfo::Unscoped,
    });
    assert!(ctx.authorization().unwrap().roles.is_some());

    // Re-scope to Project: roles of the old scope must not survive
    let new_scope = ScopeInfo::Project {
        project: make_project().into(),
        project_domain: make_domain(),
    };
    assert!(ctx.set_authorization_scope(new_scope).is_ok());
    assert!(matches!(
        ctx.authorization().unwrap().scope,
        ScopeInfo::Project { .. }
    ));
    assert_eq!(ctx.authorization().unwrap().effective_roles(), None);
}

#[test]
fn test_set_authorization_scope_fails_restricted_token() {
    let mut ctx = make_auth_ctx_with_tr(
        AuthenticationContext::Password,
        make_principal("uid"),
        make_token_restriction("pid"),
    );
    let scope = ScopeInfo::Domain(make_domain());
    assert!(matches!(
        ctx.set_authorization_scope(scope),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
    assert!(ctx.authorization().is_none());
}

#[test]
fn test_service_grant_scope_bound_to_target_project() {
    let ctx = make_service_grant_ctx("uid", "pid");
    let project_scope = ScopeInfo::Project {
        project: make_project().into(),
        project_domain: make_domain(),
    };
    assert!(ctx.validate_scope_boundaries(&project_scope).is_ok());

    let foreign = make_service_grant_ctx("uid", "other");
    assert!(matches!(
        foreign.validate_scope_boundaries(&project_scope),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
    for scope in [
        ScopeInfo::Domain(make_domain()),
        ScopeInfo::System("system".into()),
        ScopeInfo::Unscoped,
    ] {
        assert!(matches!(
            ctx.validate_scope_boundaries(&scope),
            Err(AuthenticationError::ScopeNotAllowed)
        ));
    }
}

#[test]
fn test_service_client_only_unscoped() {
    let ctx = SecurityContext::test_build()
        .authentication_context(AuthenticationContext::ServiceClient {
            actor: make_actor(),
        })
        .principal(make_workload_principal())
        .build();
    assert!(ctx.validate_scope_boundaries(&ScopeInfo::Unscoped).is_ok());
    for scope in [
        ScopeInfo::Domain(make_domain()),
        ScopeInfo::Project {
            project: make_project().into(),
            project_domain: make_domain(),
        },
        ScopeInfo::System("system".into()),
    ] {
        assert!(matches!(
            ctx.validate_scope_boundaries(&scope),
            Err(AuthenticationError::ScopeNotAllowed)
        ));
    }
    // A user principal can never be a service acting as itself.
    let user = SecurityContext::test_build()
        .authentication_context(AuthenticationContext::ServiceClient {
            actor: make_actor(),
        })
        .principal(make_principal("uid"))
        .build();
    assert!(matches!(
        user.validate(),
        Err(AuthenticationError::AuthzPrincipalMismatch)
    ));
}

#[test]
fn test_on_behalf_of_plain_subject_scopes() {
    let ctx = on_behalf_of_ctx(
        make_on_behalf_of(None, &["password"]),
        make_principal("uid"),
    );
    assert!(ctx.validate().is_ok());
    assert!(
        ctx.validate_scope_boundaries(&ScopeInfo::Project {
            project: make_project().into(),
            project_domain: make_domain(),
        })
        .is_ok()
    );
    assert!(
        ctx.validate_scope_boundaries(&ScopeInfo::Domain(make_domain()))
            .is_ok()
    );
    // No token-from-token, no system scope, no unscoped token.
    for scope in [ScopeInfo::System("system".into()), ScopeInfo::Unscoped] {
        assert!(matches!(
            ctx.validate_scope_boundaries(&scope),
            Err(AuthenticationError::ScopeNotAllowed)
        ));
    }
}

#[test]
fn test_on_behalf_of_delegated_subject_bound_to_its_project() {
    let ctx = on_behalf_of_ctx(
        make_on_behalf_of(Some("pid"), &["application_credential"]),
        make_principal("uid"),
    );
    let project = |id: &str| ScopeInfo::Project {
        project: ProjectRef {
            id: id.into(),
            ..make_project().into()
        },
        project_domain: make_domain(),
    };
    assert!(ctx.validate_scope_boundaries(&project("pid")).is_ok());
    assert!(matches!(
        ctx.validate_scope_boundaries(&project("other")),
        Err(AuthenticationError::ScopeNotAllowed)
    ));
    for scope in [
        ScopeInfo::Domain(make_domain()),
        ScopeInfo::System("system".into()),
        ScopeInfo::Unscoped,
    ] {
        assert!(matches!(
            ctx.validate_scope_boundaries(&scope),
            Err(AuthenticationError::ScopeNotAllowed)
        ));
    }
}

#[test]
fn test_set_authorization_scope_drops_roles_of_another_target() {
    let others = [
        ScopeInfo::Project {
            project: make_project2().into(),
            project_domain: make_domain(),
        },
        ScopeInfo::Domain(make_domain()),
        ScopeInfo::System("all".into()),
        ScopeInfo::Unscoped,
    ];
    for scope in others {
        let mut ctx = make_ctx_with_project_roles(&make_project());
        ctx.set_authorization_scope(scope.clone()).unwrap();
        assert_eq!(
            ctx.authorization().unwrap().effective_roles(),
            None,
            "roles carried over to {scope:?}"
        );
    }
}

#[test]
fn test_set_authorization_scope_keeps_roles_of_same_target() {
    let project = make_project();
    let mut ctx = make_ctx_with_project_roles(&project);
    // Same project, hydrated differently (live record vs. ids only).
    let mut live: ProjectRef = project.into();
    live.name = "live name".into();
    ctx.set_authorization_scope(ScopeInfo::Project {
        project: live,
        project_domain: make_domain(),
    })
    .unwrap();
    assert!(ctx.authorization().unwrap().effective_roles().is_some());
}

/// Every authentication method against every kind of scope. A new
/// [`AuthenticationContext`] variant has to be added here (the `match` below
/// does not compile otherwise) together with its expected row.
#[test]
fn test_scope_boundaries_matrix() {
    use AuthenticationContext as A;
    use AuthenticationError::{Forbidden, ScopeNotAllowed};

    let s = AllScopes::new();
    let token = Arc::new(FernetToken::Unscoped(
        UnscopedPayloadBuilder::default()
            .user_id("uid")
            .audit_ids(vec!["parent".to_string()].into_iter())
            .methods(vec!["password".to_string()].into_iter())
            .expires_at(Utc::now())
            .build()
            .unwrap(),
    ));
    // `s.project` is `pid`; `s.project2` is another project.
    let own = "pid";
    let app_cred = ApplicationCredential {
        project_id: own.into(),
        ..make_app_cred("uid")
    };
    let oidc = OidcContextBuilder::default()
        .idp_id("idp")
        .protocol_id("protocol")
        .build()
        .unwrap();
    let k8s = K8sContextBuilder::default()
        .token_restriction_id("tr")
        .build()
        .unwrap();
    let mapping = crate::mapping::MappingContext {
        mapping_id: "mid".into(),
        matched_rule_name: "rule".into(),
        virtual_user_id: "vuid".into(),
        is_system: false,
    };

    // Columns: domain, own project, other project, trust, system, unscoped.
    // Y: allowed, N: ScopeNotAllowed, F: Forbidden.
    let rows: Vec<(A, &str)> = vec![
        (
            A::ApplicationCredential {
                application_credential: app_cred,
                token: None,
            },
            "NYNNNN",
        ),
        (A::Oidc { oidc, token: None }, "YYYNNY"),
        (A::K8s(k8s), "NYYNNN"),
        (A::Password, "YYYYYY"),
        (A::Admin, "YYYYYY"),
        (A::Ec2Credential, "YYYYYY"),
        (A::Totp, "YYYYYY"),
        (A::Token(token.clone()), "YYYYYY"),
        (
            A::Trust {
                trust: make_trust_with_project(own),
                token: None,
            },
            "NYNFNN",
        ),
        // Presented as a bearer trust token: no rescope at all.
        (
            A::Trust {
                trust: make_trust_with_project(own),
                token: Some(token),
            },
            "NNNFNN",
        ),
        (A::WebauthN, "YYYNYY"),
        (A::Mapping(mapping), "YYYNYY"),
        (
            A::WasmPlugin {
                plugin_name: "plugin".into(),
                claims: HashMap::new(),
                token: None,
            },
            "YYYYYY",
        ),
        (
            A::ServiceGrant {
                grant: make_service_grant("uid", own),
                actor: make_actor(),
            },
            "NYNNNN",
        ),
        (
            A::ServiceClient {
                actor: make_actor(),
            },
            "NNNNNY",
        ),
        (A::OAuth2AccessToken { scopes: Vec::new() }, "YYYNYY"),
        (make_on_behalf_of(None, &["password"]), "YYYNNN"),
        (make_on_behalf_of(Some(own), &["password"]), "NYNNNN"),
    ];

    let scopes = [
        ("domain", &s.domain),
        ("own project", &s.project),
        ("other project", &s.project2),
        ("trust", &s.trust),
        ("system", &s.system),
        ("unscoped", &s.unscoped),
    ];
    for (context, expected) in rows {
        match &context {
            A::ApplicationCredential { .. }
            | A::Oidc { .. }
            | A::K8s(_)
            | A::Password
            | A::Admin
            | A::Token(_)
            | A::Trust { .. }
            | A::WebauthN
            | A::Mapping(_)
            | A::Ec2Credential
            | A::Totp
            | A::WasmPlugin { .. }
            | A::ServiceGrant { .. }
            | A::ServiceClient { .. }
            | A::OAuth2AccessToken { .. }
            | A::OnBehalfOf { .. } => {}
        }
        let ctx = make_auth_ctx_with_scope(context, make_principal("uid"));
        assert_eq!(expected.len(), scopes.len());
        for ((name, scope), expected) in scopes.iter().zip(expected.chars()) {
            let result = ctx.validate_scope_boundaries(scope);
            let matches = match expected {
                'Y' => result.is_ok(),
                'N' => matches!(result, Err(ScopeNotAllowed)),
                'F' => matches!(result, Err(Forbidden)),
                other => panic!("unknown expectation {other}"),
            };
            assert!(
                matches,
                "{:?} on {name} scope: expected {expected}, got {result:?}",
                ctx.authentication_context()
            );
        }
    }
}
