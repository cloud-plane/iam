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
use std::collections::HashSet;

use chrono::Utc;
use uuid::Uuid;

use super::principal::NAMESPACE_UUID;
use crate::application_credential::ApplicationCredential;
use crate::application_credential::ApplicationCredentialBuilder;
use crate::assignment::{AssignmentBuilder, AssignmentType};
use crate::identity::UserOptions;
use crate::identity::UserResponse;
use crate::resource::Project;
use crate::resource::{DomainRef, ProjectRef};
use crate::role::RoleRef;
use crate::role::RoleRefBuilder;
use crate::token::FernetToken;
use crate::token::TokenRestriction;
use crate::token::TokenRestrictionBuilder;
use crate::token::payload::TrustPayloadBuilder;
use crate::token::payload::UnscopedPayloadBuilder;
use crate::trust::Trust;
use crate::trust::*;
use chrono::Duration;
use std::collections::HashMap;
use std::sync::Arc;

mod aggregate;
mod boundaries;
mod context;
mod method;
mod principal;
mod scope;

// --- Fixture builders ---

fn make_user(uid: &str, enabled: bool) -> UserResponse {
    UserResponse {
        id: uid.to_string(),
        enabled,
        default_project_id: None,
        domain_id: "did".into(),
        extra: HashMap::new(),
        name: "foo".into(),
        options: UserOptions::default(),
        federated: None,
        password_expires_at: None,
    }
}

fn make_enabled_user(uid: &str) -> UserIdentityInfo {
    UserIdentityInfoBuilder::default()
        .user_id(uid)
        .user(make_user(uid, true))
        .user_domain(make_domain())
        .build()
        .unwrap()
}

fn make_disabled_user(uid: &str) -> UserIdentityInfo {
    UserIdentityInfoBuilder::default()
        .user_id(uid)
        .user(make_user(uid, false))
        .user_domain(make_domain())
        .build()
        .unwrap()
}

pub(super) fn make_principal(uid: &str) -> PrincipalInfo {
    PrincipalInfo {
        identity: IdentityInfo::User(make_enabled_user(uid)),
    }
}

fn make_project() -> Project {
    Project {
        tags: Default::default(),
        id: "pid".into(),
        domain_id: "did".into(),
        enabled: true,
        name: "proj".into(),
        description: Some("desc".into()),
        is_domain: false,
        parent_id: None,
        extra: HashMap::new(),
        options: Default::default(),
    }
}

fn make_disabled_project() -> Project {
    Project {
        id: "pid".into(),
        domain_id: "did".into(),
        enabled: false,
        name: "proj".into(),
        ..Default::default()
    }
}

fn make_project2() -> Project {
    Project {
        id: "pid2".into(),
        domain_id: "did".into(),
        enabled: true,
        name: "proj2".into(),
        ..Default::default()
    }
}

fn make_domain() -> DomainRef {
    DomainRef {
        id: "did".into(),
        name: "default".into(),
        enabled: true,
    }
}

fn make_disabled_domain() -> DomainRef {
    DomainRef {
        id: "did".into(),
        name: "default".into(),
        enabled: false,
    }
}

fn make_trust_with_project(pid: &str) -> Trust {
    TrustBuilder::default()
        .id("trust_id")
        .trustor_user_id("trustor")
        .trustee_user_id("trustee")
        .project_id(pid)
        .impersonation(false)
        .build()
        .unwrap()
}

fn make_token_restriction(pid: &str) -> TokenRestriction {
    TokenRestrictionBuilder::default()
        .allow_rescope(true)
        .allow_renew(true)
        .id("tr_id")
        .domain_id("did")
        .role_ids(vec![])
        .project_id(pid)
        .build()
        .unwrap()
}

fn admin_role() -> RoleRef {
    RoleRefBuilder::default()
        .id("admin")
        .name("admin")
        .build()
        .unwrap()
}

/// Pre-built scopes used by every scope-boundaries test.
struct AllScopes {
    project: ScopeInfo,
    project2: ScopeInfo,
    domain: ScopeInfo,
    trust: ScopeInfo,
    system: ScopeInfo,
    unscoped: ScopeInfo,
}

impl AllScopes {
    fn new() -> Self {
        // Trust scope without project (generic trust)
        let trust = TrustBuilder::default()
            .id("trust_id")
            .trustor_user_id("trustor")
            .trustee_user_id("trustee")
            .impersonation(false)
            .build()
            .unwrap();
        Self {
            project: ScopeInfo::Project {
                project: make_project().into(),
                project_domain: make_domain(),
            },
            project2: ScopeInfo::Project {
                project: make_project2().into(),
                project_domain: make_domain(),
            },
            domain: ScopeInfo::Domain(make_domain().clone()),
            trust: ScopeInfo::TrustProject(Box::new(TrustProjectInfo {
                trust: trust.clone(),
                project: make_project().into(),
                project_domain: make_domain(),
            })),
            system: ScopeInfo::System("all".into()),
            unscoped: ScopeInfo::Unscoped,
        }
    }
}

// --- Test helpers for AuthenticationResult + SecurityContext ---

fn make_password_context(principal: PrincipalInfo) -> SecurityContext {
    let auth = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::Password)
        .principal(principal)
        .build()
        .unwrap();
    SecurityContext::try_from(auth).unwrap()
}

fn make_auth_ctx_with_scope(
    ctx: AuthenticationContext,
    principal: PrincipalInfo,
) -> SecurityContext {
    let auth = AuthenticationResultBuilder::default()
        .context(ctx)
        .principal(principal)
        .build()
        .unwrap();
    SecurityContext::try_from(auth).unwrap()
}

fn make_auth_ctx_with_tr(
    ctx: AuthenticationContext,
    principal: PrincipalInfo,
    tr: TokenRestriction,
) -> SecurityContext {
    let auth = AuthenticationResultBuilder::default()
        .context(ctx)
        .principal(principal)
        .token_restriction(tr)
        .build()
        .unwrap();
    SecurityContext::try_from(auth).unwrap()
}

fn make_auth_result_unscoped(
    principal: PrincipalInfo,
    roles: Option<Vec<RoleRef>>,
) -> SecurityContext {
    let auth = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::Password)
        .principal(principal)
        .authorization(AuthzInfo {
            scope: ScopeInfo::Unscoped,
            roles,
        })
        .build()
        .unwrap();
    SecurityContext::try_from(auth).unwrap()
}

fn make_auth_result_project(
    principal: PrincipalInfo,
    project: Project,
    roles: Option<Vec<RoleRef>>,
) -> SecurityContext {
    let auth = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::Password)
        .principal(principal)
        .authorization(AuthzInfo {
            scope: ScopeInfo::Project {
                project: project.into(),
                project_domain: make_domain(),
            },
            roles,
        })
        .build()
        .unwrap();
    SecurityContext::try_from(auth).unwrap()
}

fn make_auth_result_system(
    principal: PrincipalInfo,
    roles: Option<Vec<RoleRef>>,
) -> SecurityContext {
    let auth = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::Password)
        .principal(principal)
        .authorization(AuthzInfo {
            scope: ScopeInfo::System("all".into()),
            roles,
        })
        .build()
        .unwrap();
    SecurityContext::try_from(auth).unwrap()
}

fn make_auth_result_domain(
    principal: PrincipalInfo,
    roles: Option<Vec<RoleRef>>,
) -> SecurityContext {
    let auth = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::Password)
        .principal(principal)
        .authorization(AuthzInfo {
            scope: ScopeInfo::Domain(make_domain()),
            roles,
        })
        .build()
        .unwrap();
    SecurityContext::try_from(auth).unwrap()
}

fn make_trust(trustee_uid: &str) -> Trust {
    TrustBuilder::default()
        .id("trust_id")
        .trustor_user_id("trustor")
        .trustee_user_id(trustee_uid)
        .impersonation(false)
        .build()
        .unwrap()
}

fn make_trust_no_project() -> Trust {
    TrustBuilder::default()
        .id("trust_id")
        .trustor_user_id("trustor")
        .trustee_user_id("trustee")
        .impersonation(false)
        .build()
        .unwrap()
}

fn make_trust_with_roles(roles: Option<Vec<RoleRef>>) -> SecurityContext {
    let auth = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::Password)
        .principal(make_principal("uid"))
        .authorization(AuthzInfo {
            scope: ScopeInfo::TrustProject(Box::new(TrustProjectInfo {
                trust: make_trust("uid"),
                project: ProjectRef {
                    id: "project_id".into(),
                    domain_id: "domain_id".into(),
                    enabled: true,
                    name: "project_name".into(),
                    is_domain: false,
                    parent_id: None,
                },
                project_domain: make_domain(),
            })),
            roles,
        })
        .build()
        .unwrap();
    SecurityContext::try_from(auth).unwrap()
}

fn make_app_cred(user_id: &str) -> ApplicationCredential {
    ApplicationCredentialBuilder::default()
        .id("app_cred_id")
        .name("app_cred_name")
        .project_id("pid")
        .roles(vec![])
        .unrestricted(false)
        .user_id(user_id)
        .build()
        .unwrap()
}

fn make_token_ctx(principal: PrincipalInfo) -> SecurityContext {
    let payload = UnscopedPayloadBuilder::default()
        .user_id(principal.get_user_id())
        .audit_ids(vec!["parent1".to_string(), "parent2".to_string()].into_iter())
        .methods(vec!["password".to_string()].into_iter())
        .expires_at(Utc::now())
        .build()
        .unwrap();
    let token = FernetToken::Unscoped(payload);
    let auth = AuthenticationResultBuilder::default()
        .context(AuthenticationContext::Token(Arc::new(token)))
        .principal(principal)
        .build()
        .unwrap();
    SecurityContext::try_from(auth).unwrap()
}

// --- AuthenticationContext::is_delegated (OSSA-2026-015 / ADR 0019 §2) ---

fn make_token_with_methods(methods: Vec<&str>) -> AuthenticationContext {
    let payload = UnscopedPayloadBuilder::default()
        .user_id("uid")
        .audit_ids(std::iter::empty::<String>())
        .methods(methods.into_iter().map(str::to_string))
        .expires_at(Utc::now())
        .build()
        .unwrap();
    AuthenticationContext::Token(Arc::new(FernetToken::Unscoped(payload)))
}

// --- ScopeInfo / TrustProjectInfo PartialEq (scope-drift comparisons) ---

fn make_trust_project_info(trust_id: &str, project_id: &str) -> TrustProjectInfo {
    TrustProjectInfo {
        trust: TrustBuilder::default()
            .id(trust_id)
            .trustor_user_id("trustor")
            .trustee_user_id("trustee")
            .impersonation(false)
            .build()
            .unwrap(),
        project: ProjectRef {
            id: project_id.into(),
            ..make_project().into()
        },
        project_domain: make_domain(),
    }
}

// ---- service delegation contexts (ADR 0036) ----

fn make_service_grant(grantor: &str, project_id: &str) -> crate::service_grant::ServiceGrant {
    use crate::service_grant::*;
    ServiceGrant {
        id: "gid".into(),
        version: 1,
        domain_id: "did".into(),
        grantor_user_id: grantor.into(),
        grantee: Grantee::Client {
            client_id: "cid".into(),
            client_domain_id: "did".into(),
        },
        target: GrantTarget::Project {
            project_id: project_id.into(),
            project_domain_id: "pdid".into(),
        },
        role_ids: vec!["member".into()],
        expires_at: None,
        description: None,
        enabled: true,
        created_at: Utc::now(),
        last_redeemed_at: None,
        disabled_reason: None,
    }
}

fn make_actor() -> ActorInfo {
    ActorInfo {
        client_id: "cid".into(),
        spiffe_id: "spiffe://cloud.example/ns/backup/sa/agent".into(),
    }
}

fn make_service_grant_ctx(grantor: &str, project_id: &str) -> SecurityContext {
    SecurityContext::test_build()
        .authentication_context(AuthenticationContext::ServiceGrant {
            grant: make_service_grant(grantor, project_id),
            actor: make_actor(),
        })
        .principal(make_principal("uid"))
        .build()
}

fn make_workload_principal() -> PrincipalInfo {
    PrincipalInfo {
        identity: IdentityInfo::Principal(
            PrincipalIdentityInfoBuilder::default()
                .id("spiffe://cloud.example/ns/backup/sa/agent")
                .issuer("spiffe://cloud.example")
                .domain(make_domain())
                .build()
                .unwrap(),
        ),
    }
}

// ---- on-behalf-of context (ADR 0036 §6) ----

fn make_on_behalf_of(
    delegated_project_id: Option<&str>,
    methods: &[&str],
) -> AuthenticationContext {
    AuthenticationContext::OnBehalfOf {
        actor: make_actor(),
        delegated_project_id: delegated_project_id.map(str::to_string),
        delegated_role_ids: delegated_project_id.map(|_| vec!["member".to_string()]),
        application_credential_id: delegated_project_id.map(|_| "ac1".to_string()),
        subject_methods: methods.iter().map(|m| m.to_string()).collect(),
        auth_time: Utc::now(),
        root_jti: "root".into(),
        root_exp: None,
    }
}

fn on_behalf_of_ctx(context: AuthenticationContext, principal: PrincipalInfo) -> SecurityContext {
    SecurityContext::test_build()
        .authentication_context(context)
        .principal(principal)
        .build()
}

// --- Roles are bound to the scope they were resolved for ---

fn make_ctx_with_project_roles(project: &Project) -> SecurityContext {
    let mut ctx = make_password_context(make_principal("uid"));
    ctx.set_authorization(
        AuthzInfoBuilder::default()
            .scope(ScopeInfo::Project {
                project: project.clone().into(),
                project_domain: make_domain(),
            })
            .roles(vec![RoleRefBuilder::default().id("admin").build().unwrap()])
            .build()
            .unwrap(),
    );
    ctx
}
