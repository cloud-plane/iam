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

use std::ops::Deref;

use openstack_keystone_api_types::scope as api_scope;
use openstack_keystone_api_types::v3::auth::token::{System, TokenConfirmation};
use openstack_keystone_api_types::v3::auth::token::{TokenBuilder, UserBuilder};
use openstack_keystone_core_types::auth::ScopeInfo;
use openstack_keystone_core_types::auth::*;
use openstack_keystone_core_types::error::BuilderError;

use crate::auth::ValidatedSecurityContext;

impl TryFrom<&ValidatedSecurityContext> for TokenBuilder {
    type Error = BuilderError;

    fn try_from(vsc: &ValidatedSecurityContext) -> Result<Self, Self::Error> {
        let ctx = vsc.deref();

        let fernet = ctx.token().ok_or_else(|| {
            BuilderError::Validation("security context does not contain a FernetToken".to_string())
        })?;

        // Report what the token was issued with, not what the context derived
        // from it: validating a token wraps it into
        // `AuthenticationContext::Token`, which adds a synthetic `token`
        // method and a fresh audit id that were never part of the token. For
        // a freshly issued token both match the context, since the payload is
        // built from it.
        let mut methods: Vec<String> = fernet.methods().to_vec();
        methods.sort();
        let response = TokenBuilder::default()
            .issued_at(*fernet.issued_at())
            .expires_at(*fernet.expires_at())
            .audit_ids(fernet.audit_ids().to_vec())
            .methods(methods);

        let response = match ctx.confirmation() {
            Some(cnf) => response.cnf(TokenConfirmation {
                jkt: cnf.jkt.clone(),
            }),
            None => response,
        };

        let response = fill_identity_info(response, ctx)?;

        match ctx.authorization() {
            Some(authz) => fill_scope(response, authz),
            None => Ok(response),
        }
    }
}

/// Fill identity information in the Token response.
fn fill_identity_info(
    response: TokenBuilder,
    ctx: &SecurityContext,
) -> Result<TokenBuilder, BuilderError> {
    match &ctx.principal().identity {
        IdentityInfo::User(user) => {
            let mut user_builder = UserBuilder::default();
            user_builder.id(user.user_id.clone());
            if let Some(user_name) = user.user.as_ref().map(|u| u.name.clone()) {
                user_builder.name(user_name);
            }
            if let Some(password_expires_at) =
                user.user.as_ref().and_then(|u| u.password_expires_at)
            {
                user_builder.password_expires_at(password_expires_at);
            }
            let user_domain: openstack_keystone_api_types::scope::Domain =
                user.user_domain.as_ref().map(Into::into).ok_or_else(|| {
                    BuilderError::Validation("user identity: user_domain not populated".to_string())
                })?;
            user_builder.domain(user_domain);
            Ok(response.user(user_builder.build()?))
        }
        IdentityInfo::Principal(principal) => {
            let mut user_builder = UserBuilder::default();
            user_builder.id(ctx.principal().get_user_id().clone());
            // Use resolved user name from mapping rule if available, fall back
            // to id
            user_builder.name(
                principal
                    .resolved_user_name
                    .clone()
                    .unwrap_or_else(|| principal.id.clone()),
            );
            let identity_domain: openstack_keystone_api_types::scope::Domain =
                principal.domain.as_ref().map(Into::into).ok_or_else(|| {
                    BuilderError::Validation("principal identity: domain not populated".to_string())
                })?;
            user_builder.domain(identity_domain);
            Ok(response.user(user_builder.build()?))
        }
    }
}

/// Fill the scope information in the Token response.
fn fill_scope(response: TokenBuilder, authz: &AuthzInfo) -> Result<TokenBuilder, BuilderError> {
    let response = match &authz.scope {
        ScopeInfo::Domain(core_domain) => {
            let api_domain: api_scope::Domain = core_domain.clone().into();
            response.domain(api_domain)
        }
        ScopeInfo::Project {
            project,
            project_domain,
        } => response.project(api_scope::Project {
            id: project.id.clone(),
            name: project.name.clone(),
            domain: project_domain.into(),
        }),
        ScopeInfo::System(_system_id) => response.system(System { all: true }),
        ScopeInfo::TrustProject(tpi) => response
            .project(api_scope::Project {
                id: tpi.project.id.clone(),
                name: tpi.project.name.clone(),
                domain: tpi.project_domain.clone().into(),
            })
            .trust(&tpi.trust),
        // An unscoped token carries neither roles nor a catalog (parity with
        // python keystone), even when an empty role list was resolved.
        ScopeInfo::Unscoped => return Ok(response),
    };

    Ok(match authz.effective_roles() {
        Some(roles) => response.roles(roles.iter().cloned().map(Into::into).collect::<Vec<_>>()),
        None => response,
    })
}

#[cfg(test)]
mod tests {
    use openstack_keystone_core_types::resource::{Domain as CoreDomain, DomainRef};
    use openstack_keystone_core_types::role::RoleRef;
    use openstack_keystone_core_types::token::{FernetToken, UnscopedPayload};

    use super::*;

    fn vsc_with_authz(authz: AuthzInfo) -> ValidatedSecurityContext {
        let user_domain = CoreDomain {
            id: "user_domain_id".into(),
            enabled: true,
            ..Default::default()
        };
        ValidatedSecurityContext::test_new(
            SecurityContext::test_build()
                .authentication_context(AuthenticationContext::Password)
                .principal(PrincipalInfo {
                    identity: IdentityInfo::User(
                        UserIdentityInfoBuilder::default()
                            .user_id("bar")
                            .user_domain(user_domain)
                            .build()
                            .unwrap(),
                    ),
                })
                .token(FernetToken::Unscoped(UnscopedPayload {
                    user_id: "bar".into(),
                    ..Default::default()
                }))
                .authorization(authz)
                .build(),
        )
    }

    /// An unscoped token has no `roles` key, even when an empty role list was
    /// resolved (python keystone parity, tempest `test_rescope_token`).
    #[test]
    fn test_unscoped_token_has_no_roles() {
        let authz = AuthzInfoBuilder::default()
            .scope(ScopeInfo::Unscoped)
            .roles(Vec::<RoleRef>::new())
            .build()
            .unwrap();
        let token = TokenBuilder::try_from(&vsc_with_authz(authz))
            .unwrap()
            .build()
            .unwrap();
        assert!(token.roles.is_none());
        assert!(token.project.is_none());
        assert!(token.domain.is_none());
    }

    /// A scoped token keeps reporting its resolved roles.
    #[test]
    fn test_scoped_token_keeps_roles() {
        let authz = AuthzInfoBuilder::default()
            .scope(ScopeInfo::Domain(DomainRef {
                id: "user_domain_id".into(),
                enabled: true,
                ..Default::default()
            }))
            .roles(vec![RoleRef {
                id: "rid".into(),
                name: Some("member".into()),
                domain_id: None,
            }])
            .build()
            .unwrap();
        let token = TokenBuilder::try_from(&vsc_with_authz(authz))
            .unwrap()
            .build()
            .unwrap();
        assert_eq!(token.roles.map(|r| r.len()), Some(1));
        assert!(token.domain.is_some());
    }
}
