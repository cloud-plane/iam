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
// Crypto inventory: INV-1; see doc/src/contributor/crypto-inventory.md
//! # Invitation provider (ADR 0046)

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use chrono::{Duration, Utc};
use rand::distr::{Alphanumeric, SampleString};
use sha2::{Digest, Sha256};

use openstack_keystone_config::Config;
use openstack_keystone_core_types::assignment::RoleAssignmentListParametersBuilder;
use openstack_keystone_core_types::auth::{AuthenticationContext, IdentityInfo, SecurityContext};
use openstack_keystone_core_types::events::{Event, EventPayload, Operation};
use openstack_keystone_core_types::invitation::*;

use crate::auth::ExecutionContext;
use crate::events::AuditDispatchError;
use crate::invitation::backend::InvitationBackend;
use crate::invitation::{InvitationApi, InvitationProviderError};
use crate::keystone::ServiceState;
use crate::plugin_manager::PluginManagerApi;

/// The only backend registered for the invitation provider.
const BACKEND_NAME: &str = "raft";

/// Issuer recorded for local principals.
pub const LOCAL_ISSUER: &str = "local";

/// Methods an inviter's token may be built from (ADR 0046 §5): interactive
/// human logins only.
const INTERACTIVE_METHODS: [&str; 5] = ["password", "totp", "x509", "openid", "token"];

/// Maximum number of grants in one invitation.
const MAX_GRANTS: usize = 50;

/// Audit and hook event of an operation on one invitation. IDs only.
pub fn invitation_event(operation: Operation, domain_id: &str, id: &str) -> Event {
    Event::new(
        operation,
        EventPayload::Invitation {
            domain_id: domain_id.to_string(),
            id: id.to_string(),
        },
    )
}

/// SHA-256 of an invitation token, the lookup key stored in the record.
pub fn token_hash(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// Token length in characters: 44 alphanumerics carry about 262 bits.
const TOKEN_LEN: usize = 44;

/// Generate a token from the OS-seeded RNG, at least 256 bits of entropy.
fn generate_token() -> String {
    Alphanumeric.sample_string(&mut rand::rng(), TOKEN_LEN)
}

/// Hex SHA-256 digest of an email hint ([`email_hint_hash`]).
fn hash_email(email: &str) -> String {
    email_hint_hash(email, |b| Sha256::digest(b).into())
}

/// Whether the caller's authentication chain may invite (ADR 0046 §5): an
/// interactive human login, never delegated. Keyed on the authentication
/// chain, never on the token scope.
fn ensure_interactive_human(sc: &SecurityContext) -> Result<(), InvitationProviderError> {
    let forbidden = |msg: &str| Err(InvitationProviderError::Forbidden(msg.to_string()));
    if !matches!(sc.principal().identity, IdentityInfo::User(_)) {
        return forbidden("invitations can only be created by users");
    }
    if sc.token_restriction().is_some() {
        return forbidden("a restricted token cannot create invitations");
    }
    let ctx = sc.authentication_context();
    let interactive = match ctx {
        AuthenticationContext::Password
        | AuthenticationContext::Totp
        | AuthenticationContext::WebauthN
        | AuthenticationContext::Oidc { .. } => true,
        AuthenticationContext::Token(_) => ctx
            .methods()
            .iter()
            .all(|m| INTERACTIVE_METHODS.contains(&m.as_str())),
        _ => false,
    };
    if !interactive || ctx.is_delegated() {
        return forbidden("only an interactive login may create invitations");
    }
    Ok(())
}

/// Role ids `user_id` holds on a domain or project from role assignments
/// (groups, inheritance and implied roles included), never from a token's
/// scoped roles.
async fn assigned_role_ids(
    state: &ServiceState,
    user_id: &str,
    domain_id: Option<&str>,
    project_id: Option<&str>,
) -> Result<BTreeSet<String>, InvitationProviderError> {
    let mut builder = RoleAssignmentListParametersBuilder::default();
    builder
        .user_id(user_id)
        .effective(true)
        .resolve_implied_roles(true);
    if let Some(domain_id) = domain_id {
        builder.domain_id(domain_id);
    }
    if let Some(project_id) = project_id {
        builder.project_id(project_id);
    }
    let params = builder
        .build()
        .map_err(|e| InvitationProviderError::Provider(e.to_string()))?;
    Ok(state
        .provider
        .get_assignment_provider()
        .list_role_assignments(&ExecutionContext::internal(state), &params)
        .await
        .map_err(|e| InvitationProviderError::Provider(e.to_string()))?
        .into_iter()
        .map(|a| a.role_id)
        .collect())
}

/// Check every offered role against the roles the inviter holds on the same
/// target (ADR 0046 §5: an invitation never grants more than the inviter could
/// grant directly).
fn ensure_roles_bounded(
    what: &str,
    role_ids: &[String],
    held: &BTreeSet<String>,
) -> Result<(), InvitationProviderError> {
    if role_ids.is_empty() {
        return Err(InvitationProviderError::Validation(format!(
            "a grant on {what} needs at least one role"
        )));
    }
    for role in role_ids {
        if !held.contains(role) {
            return Err(InvitationProviderError::Validation(format!(
                "role {role} is not held by the inviter on {what}"
            )));
        }
    }
    Ok(())
}

/// Invitation provider.
pub struct InvitationService {
    /// Backend driver.
    backend_driver: Arc<dyn InvitationBackend>,
}

impl InvitationService {
    /// Create a new `InvitationService`.
    pub fn new<P: PluginManagerApi>(
        _config: &Config,
        plugin_manager: &P,
    ) -> Result<Self, InvitationProviderError> {
        let backend_driver = plugin_manager.get_invitation_backend(BACKEND_NAME)?.clone();
        Ok(Self { backend_driver })
    }
}

#[async_trait]
impl InvitationApi for InvitationService {
    #[tracing::instrument(name = "provider.invitation.create", level = "debug", skip_all)]
    async fn create_invitation<'a>(
        &self,
        ctx: &ExecutionContext<'a>,
        data: InvitationCreate,
    ) -> Result<InvitationCreated, InvitationProviderError> {
        let state = ctx.state();
        let internal = ExecutionContext::internal(state);
        let sc = ctx.ctx().ok_or_else(|| {
            InvitationProviderError::Forbidden(
                "invitations are created by an authenticated user".to_string(),
            )
        })?;
        ensure_interactive_human(sc)?;
        let inviter = sc.principal().get_user_id();

        if data.grants.is_empty() || data.grants.len() > MAX_GRANTS {
            return Err(InvitationProviderError::Validation(format!(
                "an invitation needs between 1 and {MAX_GRANTS} grants"
            )));
        }
        let lifetime = data.lifetime_secs.unwrap_or(DEFAULT_LIFETIME_SECS);
        if lifetime <= 0 || lifetime > MAX_LIFETIME_SECS {
            return Err(InvitationProviderError::Validation(format!(
                "lifetime_secs must be between 1 and {MAX_LIFETIME_SECS}"
            )));
        }
        let max_auth_age = data.max_auth_age_secs.unwrap_or(DEFAULT_MAX_AUTH_AGE_SECS);
        if max_auth_age <= 0 || max_auth_age > DEFAULT_MAX_AUTH_AGE_SECS * 6 {
            return Err(InvitationProviderError::Validation(
                "max_auth_age_secs is out of range".to_string(),
            ));
        }

        let domain_enabled = state
            .provider
            .get_resource_provider()
            .get_domain(&internal, &data.domain_id)
            .await
            .map_err(|e| InvitationProviderError::Provider(e.to_string()))?
            .is_some_and(|d| d.enabled);
        if !domain_enabled {
            return Err(InvitationProviderError::Validation(format!(
                "domain {} does not exist or is disabled",
                data.domain_id
            )));
        }

        // Bound every offered grant by what the inviter holds on the same
        // target.
        for grant in &data.grants {
            match grant {
                InvitationGrant::Domain { role_ids } => {
                    let held =
                        assigned_role_ids(state, &inviter, Some(&data.domain_id), None).await?;
                    ensure_roles_bounded("the domain", role_ids, &held)?;
                }
                InvitationGrant::Project {
                    project_id,
                    role_ids,
                } => {
                    let project = state
                        .provider
                        .get_resource_provider()
                        .get_project(&internal, project_id)
                        .await
                        .map_err(|e| InvitationProviderError::Provider(e.to_string()))?
                        .filter(|p| p.enabled && p.domain_id == data.domain_id)
                        .ok_or_else(|| {
                            InvitationProviderError::Validation(format!(
                                "project {project_id} is not an enabled project of the domain"
                            ))
                        })?;
                    let held = assigned_role_ids(state, &inviter, None, Some(&project.id)).await?;
                    ensure_roles_bounded("the project", role_ids, &held)?;
                }
                InvitationGrant::Group { .. } => {
                    return Err(InvitationProviderError::Validation(
                        "group membership grants are not supported yet".to_string(),
                    ));
                }
            }
        }

        let invitee = match data.invitee {
            InviteeCreate::Email { email } => {
                if email.trim().is_empty() || email.len() > 254 || !email.contains('@') {
                    return Err(InvitationProviderError::Validation(
                        "invalid email address".to_string(),
                    ));
                }
                InviteeHint::Email {
                    email_hash: hash_email(&email),
                }
            }
            InviteeCreate::LinkOnly => InviteeHint::LinkOnly,
            InviteeCreate::User { user } => InviteeHint::User { user },
        };

        let token = generate_token();
        let now = Utc::now();
        let invitation = Invitation {
            id: uuid::Uuid::new_v4().simple().to_string(),
            version: 1,
            domain_id: data.domain_id,
            invited_by: UserRef {
                issuer: LOCAL_ISSUER.to_string(),
                user_id: inviter,
            },
            invitee,
            grants: data.grants,
            state: InvitationState::Pending,
            created_at: now,
            expires_at: now + Duration::seconds(lifetime),
            ended_at: None,
            max_auth_age_secs: max_auth_age,
            accepted_by: None,
            claimed_at: None,
            token_hash: token_hash(&token),
            delivery: DeliveryState::None,
        };
        let event = invitation_event(Operation::Create, &invitation.domain_id, &invitation.id);
        let op = async {
            self.backend_driver
                .create_invitation(state, invitation)
                .await
        };
        let invitation = crate::audited_if_ctx! {
            ctx: ctx,
            event: event,
            operation: op,
            on_audit_error: |_: AuditDispatchError| InvitationProviderError::Provider(
                "audit dispatch failed; operation not performed".to_string()
            ),
        }?;
        Ok(InvitationCreated { invitation, token })
    }

    #[tracing::instrument(name = "provider.invitation.get", level = "debug", skip_all, fields(domain_id = %domain_id, id = %id))]
    async fn get_invitation<'a>(
        &self,
        ctx: &ExecutionContext<'a>,
        domain_id: &'a str,
        id: &'a str,
    ) -> Result<Option<Invitation>, InvitationProviderError> {
        self.backend_driver
            .get_invitation(ctx.state(), domain_id, id)
            .await
    }

    #[tracing::instrument(name = "provider.invitation.list", level = "debug", skip_all)]
    async fn list_invitations<'a>(
        &self,
        ctx: &ExecutionContext<'a>,
        params: &InvitationListParameters,
    ) -> Result<Vec<Invitation>, InvitationProviderError> {
        self.backend_driver
            .list_invitations(ctx.state(), params)
            .await
    }

    #[tracing::instrument(name = "provider.invitation.revoke", level = "debug", skip_all, fields(domain_id = %domain_id, id = %id))]
    async fn revoke_invitation<'a>(
        &self,
        ctx: &ExecutionContext<'a>,
        domain_id: &'a str,
        id: &'a str,
    ) -> Result<Invitation, InvitationProviderError> {
        let state = ctx.state();
        let current = self
            .backend_driver
            .get_invitation(state, domain_id, id)
            .await?
            .ok_or_else(|| InvitationProviderError::NotFound(id.to_string()))?;
        let revoked = current
            .transition(InvitationState::Revoked, Utc::now())
            .ok_or_else(|| {
                InvitationProviderError::Conflict("only a pending invitation can be revoked".into())
            })?;
        let op = async { self.backend_driver.update_invitation(state, revoked).await };
        crate::audited_if_ctx! {
            ctx: ctx,
            event: invitation_event(Operation::Revoke, domain_id, id),
            operation: op,
            on_audit_error: |_: AuditDispatchError| InvitationProviderError::Provider(
                "audit dispatch failed; operation not performed".to_string()
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use openstack_keystone_core_types::assignment::{Assignment, AssignmentType};
    use openstack_keystone_core_types::auth::{
        PrincipalInfo, SecurityContextTestingBuilder, UserIdentityInfo,
    };
    use openstack_keystone_core_types::resource::{Domain, Project};

    use super::*;
    use crate::assignment::MockAssignmentProvider;
    use crate::auth::ValidatedSecurityContext;
    use crate::invitation::backend::MockInvitationBackend;
    use crate::provider::Provider;
    use crate::resource::MockResourceProvider;
    use crate::tests::get_mocked_state;

    fn vsc(auth: AuthenticationContext) -> ValidatedSecurityContext {
        ValidatedSecurityContext::test_new(
            SecurityContextTestingBuilder::default()
                .authentication_context(auth)
                .principal(PrincipalInfo {
                    identity: IdentityInfo::User(UserIdentityInfo {
                        user_id: "u1".to_string(),
                        user: None,
                        user_core: None,
                        user_domain: None,
                        user_groups: Vec::new(),
                    }),
                })
                .build(),
        )
    }

    fn assignment(role_id: &str, target: &str, r#type: AssignmentType) -> Assignment {
        Assignment {
            actor_id: "u1".into(),
            role_id: role_id.into(),
            role_name: None,
            target_id: target.into(),
            r#type,
            inherited: false,
            implied_via: None,
        }
    }

    /// State where domain `d1` is enabled, project `p1` belongs to it, and the
    /// caller holds `manager` on the domain and `member` on the project.
    async fn state() -> ServiceState {
        let mut resource = MockResourceProvider::default();
        resource.expect_get_domain().returning(|_, id| {
            Ok((id == "d1").then(|| Domain {
                id: id.to_string(),
                enabled: true,
                name: "d1".into(),
                ..Default::default()
            }))
        });
        resource.expect_get_project().returning(|_, id| {
            Ok(Some(Project {
                id: id.to_string(),
                domain_id: "d1".into(),
                enabled: true,
                name: "p".into(),
                ..Default::default()
            }))
        });
        let mut assign = MockAssignmentProvider::default();
        assign.expect_list_role_assignments().returning(|_, q| {
            Ok(if q.project_id.is_some() {
                vec![assignment("member", "p1", AssignmentType::UserProject)]
            } else {
                vec![assignment("manager", "d1", AssignmentType::UserDomain)]
            })
        });
        get_mocked_state(
            None,
            Some(
                Provider::mocked_builder()
                    .mock_resource(resource)
                    .mock_assignment(assign),
            ),
        )
        .await
    }

    fn service() -> InvitationService {
        let mut backend = MockInvitationBackend::new();
        backend.expect_create_invitation().returning(|_, i| Ok(i));
        backend.expect_update_invitation().returning(|_, i| Ok(i));
        backend.expect_get_invitation().returning(|_, domain, id| {
            Ok(Some(Invitation {
                id: id.to_string(),
                version: 1,
                domain_id: domain.to_string(),
                invited_by: UserRef {
                    issuer: LOCAL_ISSUER.into(),
                    user_id: "u1".into(),
                },
                invitee: InviteeHint::LinkOnly,
                grants: vec![],
                state: InvitationState::Pending,
                created_at: Utc::now(),
                expires_at: Utc::now() + Duration::hours(1),
                ended_at: None,
                max_auth_age_secs: DEFAULT_MAX_AUTH_AGE_SECS,
                accepted_by: None,
                claimed_at: None,
                token_hash: [0; 32],
                delivery: DeliveryState::None,
            }))
        });
        InvitationService {
            backend_driver: Arc::new(backend),
        }
    }

    fn create(grants: Vec<InvitationGrant>, invitee: InviteeCreate) -> InvitationCreate {
        InvitationCreate {
            domain_id: "d1".into(),
            invitee,
            grants,
            lifetime_secs: None,
            max_auth_age_secs: None,
        }
    }

    fn domain_grant(role: &str) -> InvitationGrant {
        InvitationGrant::Domain {
            role_ids: vec![role.into()],
        }
    }

    #[tokio::test]
    async fn test_create_returns_token_and_stores_only_hash() {
        let state = state().await;
        let v = vsc(AuthenticationContext::Password);
        let ctx = ExecutionContext::from_auth(&state, &v);
        let out = service()
            .create_invitation(
                &ctx,
                create(
                    vec![domain_grant("manager")],
                    InviteeCreate::Email {
                        email: "A@Example.com".into(),
                    },
                ),
            )
            .await;
        let out = out.unwrap_or_else(|e| panic!("create failed: {e}"));
        assert_eq!(out.token.len(), TOKEN_LEN);
        assert_eq!(out.invitation.token_hash, token_hash(&out.token));
        assert_eq!(out.invitation.state, InvitationState::Pending);
        assert_eq!(out.invitation.invited_by.user_id, "u1");
        // The plaintext address is not in the record, only its hash.
        assert_eq!(
            out.invitation.invitee,
            InviteeHint::Email {
                email_hash: hash_email("a@example.com")
            }
        );
    }

    #[tokio::test]
    async fn test_create_rejects_role_the_inviter_lacks() {
        let state = state().await;
        let v = vsc(AuthenticationContext::Password);
        let ctx = ExecutionContext::from_auth(&state, &v);
        let err = service()
            .create_invitation(
                &ctx,
                create(vec![domain_grant("admin")], InviteeCreate::LinkOnly),
            )
            .await;
        assert!(matches!(err, Err(InvitationProviderError::Validation(_))));
        // A project grant is bounded by the roles on the project, not the
        // domain role.
        let err = service()
            .create_invitation(
                &ctx,
                create(
                    vec![InvitationGrant::Project {
                        project_id: "p1".into(),
                        role_ids: vec!["manager".into()],
                    }],
                    InviteeCreate::LinkOnly,
                ),
            )
            .await;
        assert!(matches!(err, Err(InvitationProviderError::Validation(_))));
    }

    #[tokio::test]
    async fn test_create_rejects_non_interactive_and_unauthenticated() {
        let state = state().await;
        let data = || create(vec![domain_grant("manager")], InviteeCreate::LinkOnly);
        for auth in [
            AuthenticationContext::Admin,
            AuthenticationContext::Ec2Credential,
        ] {
            let v = vsc(auth);
            let ctx = ExecutionContext::from_auth(&state, &v);
            let err = service().create_invitation(&ctx, data()).await;
            assert!(matches!(err, Err(InvitationProviderError::Forbidden(_))));
        }
        let internal = ExecutionContext::internal(&state);
        let err = service().create_invitation(&internal, data()).await;
        assert!(matches!(err, Err(InvitationProviderError::Forbidden(_))));
    }

    #[tokio::test]
    async fn test_create_validates_input() {
        let state = state().await;
        let v = vsc(AuthenticationContext::Password);
        let ctx = ExecutionContext::from_auth(&state, &v);
        let svc = service();
        let mut data = create(vec![], InviteeCreate::LinkOnly);
        assert!(svc.create_invitation(&ctx, data.clone()).await.is_err());
        data.grants = vec![domain_grant("manager")];
        data.lifetime_secs = Some(MAX_LIFETIME_SECS + 1);
        assert!(svc.create_invitation(&ctx, data.clone()).await.is_err());
        data.lifetime_secs = None;
        data.domain_id = "other".into();
        assert!(svc.create_invitation(&ctx, data.clone()).await.is_err());
        data.domain_id = "d1".into();
        data.invitee = InviteeCreate::Email {
            email: "not-an-address".into(),
        };
        assert!(svc.create_invitation(&ctx, data).await.is_err());
        let group = create(
            vec![InvitationGrant::Group {
                group_id: "g".into(),
            }],
            InviteeCreate::LinkOnly,
        );
        assert!(svc.create_invitation(&ctx, group).await.is_err());
    }

    #[tokio::test]
    async fn test_revoke_pending() {
        let state = state().await;
        let v = vsc(AuthenticationContext::Password);
        let ctx = ExecutionContext::from_auth(&state, &v);
        let revoked = service().revoke_invitation(&ctx, "d1", "i1").await;
        assert_eq!(
            revoked.map(|i| (i.state, i.version)).ok(),
            Some((InvitationState::Revoked, 2))
        );
    }

    #[test]
    fn test_token_hash_is_stable_and_tokens_differ() {
        assert_eq!(token_hash("abc"), token_hash("abc"));
        assert_ne!(token_hash("abc"), token_hash("abd"));
        assert_ne!(generate_token(), generate_token());
    }
}
