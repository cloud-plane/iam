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
use subtle::ConstantTimeEq;

use openstack_keystone_config::Config;
use openstack_keystone_core_types::assignment::RoleAssignmentListParametersBuilder;
use openstack_keystone_core_types::assignment::{
    Assignment, AssignmentCreate, AssignmentCreateBuilder, AssignmentType,
};
use openstack_keystone_core_types::auth::{IdentityInfo, SecurityContext};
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

/// Roles whose holder may invite into a domain (ADR 0046 §5), by name.
const INVITER_ROLES: [&str; 2] = ["manager", "admin"];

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
    // One list decides for direct logins and for tokens rescoped from them.
    let interactive = ctx
        .methods()
        .iter()
        .all(|m| INTERACTIVE_METHODS.contains(&m.as_str()));
    if !interactive || ctx.is_delegated() {
        return forbidden("only an interactive login may create invitations");
    }
    Ok(())
}

/// Roles `user_id` holds on a domain or project from role assignments
/// (groups, inheritance and implied roles included), never from a token's
/// scoped roles. Returns `(role_id, role_name)` pairs.
async fn assigned_roles(
    state: &ServiceState,
    user_id: &str,
    domain_id: Option<&str>,
    project_id: Option<&str>,
) -> Result<BTreeSet<(String, Option<String>)>, InvitationProviderError> {
    let mut builder = RoleAssignmentListParametersBuilder::default();
    builder
        .user_id(user_id)
        .effective(true)
        .include_names(true)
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
        .map(|a| (a.role_id, a.role_name))
        .collect())
}

/// Whether the roles include `admin`.
fn is_admin_role(roles: &BTreeSet<(String, Option<String>)>) -> bool {
    roles
        .iter()
        .any(|(_, name)| name.as_deref() == Some("admin"))
}

/// Whether the roles include one that may invite (`manager` or `admin`).
fn may_invite(roles: &BTreeSet<(String, Option<String>)>) -> bool {
    roles
        .iter()
        .any(|(_, name)| name.as_deref().is_some_and(|n| INVITER_ROLES.contains(&n)))
}

/// Check every offered role against the roles the inviter holds on the same
/// target (ADR 0046 §5: an invitation never grants more than the inviter could
/// grant directly). `admin` can be offered only by an admin; `manager` only by
/// an admin too, until a domain setting allows manager-to-manager invitations
/// (no such setting exists yet, so the stricter rule applies).
fn ensure_roles_bounded(
    what: &str,
    role_ids: &[String],
    held: &BTreeSet<(String, Option<String>)>,
    inviter_is_admin: bool,
) -> Result<(), InvitationProviderError> {
    if role_ids.is_empty() {
        return Err(InvitationProviderError::Validation(format!(
            "a grant on {what} needs at least one role"
        )));
    }
    for role in role_ids {
        let Some((_, name)) = held.iter().find(|(id, _)| id == role) else {
            return Err(InvitationProviderError::Validation(format!(
                "role {role} is not held by the inviter on {what}"
            )));
        };
        if name.as_deref().is_some_and(|n| INVITER_ROLES.contains(&n)) && !inviter_is_admin {
            return Err(InvitationProviderError::Forbidden(format!(
                "only an admin of the domain may offer the manager or admin role ({role})"
            )));
        }
    }
    Ok(())
}

/// Check that `inviter` may offer `grants` on `domain_id` right now (ADR 0046
/// §5): a manager or admin of the domain by current assignment, and every
/// offered role bounded by what they hold on the same target. A domain
/// manager administers the domain's projects, so their domain roles bound
/// project grants too. Run at create and again at accept, so an invitation
/// never outlives the inviter's rights.
async fn ensure_offer_allowed(
    state: &ServiceState,
    inviter: &str,
    domain_id: &str,
    grants: &[InvitationGrant],
) -> Result<(), InvitationProviderError> {
    let internal = ExecutionContext::internal(state);
    let domain_roles = assigned_roles(state, inviter, Some(domain_id), None).await?;
    if !may_invite(&domain_roles) {
        return Err(InvitationProviderError::Forbidden(
            "only a manager or admin of the domain may invite".to_string(),
        ));
    }
    let inviter_is_admin = is_admin_role(&domain_roles);
    for grant in grants {
        match grant {
            InvitationGrant::Domain { role_ids } => {
                ensure_roles_bounded("the domain", role_ids, &domain_roles, inviter_is_admin)?;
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
                    .filter(|p| p.enabled && p.domain_id == domain_id)
                    .ok_or_else(|| {
                        InvitationProviderError::Validation(format!(
                            "project {project_id} is not an enabled project of the domain"
                        ))
                    })?;
                let mut held = assigned_roles(state, inviter, None, Some(&project.id)).await?;
                held.extend(domain_roles.iter().cloned());
                ensure_roles_bounded("the project", role_ids, &held, inviter_is_admin)?;
            }
            InvitationGrant::Group { .. } => {
                return Err(InvitationProviderError::Validation(
                    "group membership grants are not supported yet".to_string(),
                ));
            }
        }
    }
    Ok(())
}

/// Cheap syntactic check of an email hint: one `@`, a non-empty local part, a
/// dotted domain part, no whitespace, at most 254 bytes. Delivery and the
/// verified-email match are the real checks.
fn is_plausible_email(email: &str) -> bool {
    let email = email.trim();
    email.len() <= 254
        && !email.contains(char::is_whitespace)
        && email.split_once('@').is_some_and(|(local, domain)| {
            !local.is_empty()
                && !domain.contains('@')
                && domain.contains('.')
                && !domain.starts_with('.')
                && !domain.ends_with('.')
        })
}

/// Methods an accepting login may be built from (ADR 0046 §4): an
/// interactive login itself, never a token derived from one.
const ACCEPT_METHODS: [&str; 4] = ["password", "totp", "x509", "openid"];

/// Who the authenticated caller is, once it passed the accept rules.
struct Acceptor {
    user: UserRef,
}

/// Authenticate the caller of accept or decline (ADR 0046 §4). An allowlist
/// of interactive logins, not a blocklist: password, TOTP, WebAuthn or OIDC,
/// never a `token`-derived or delegated chain, never a restricted token. The
/// login must be fresher than the invitation's `max_auth_age_secs`, so a
/// stolen long-lived token or one minted by a non-interactive credential
/// cannot accept. Keyed on the authentication chain, never on the token
/// scope.
fn authenticate_acceptor(
    sc: &SecurityContext,
    max_auth_age_secs: i64,
    now: chrono::DateTime<Utc>,
) -> Result<Acceptor, InvitationProviderError> {
    let forbidden = |msg: &str| Err(InvitationProviderError::Forbidden(msg.to_string()));
    if !matches!(sc.principal().identity, IdentityInfo::User(_)) {
        return forbidden("invitations can only be answered by users");
    }
    if sc.token_restriction().is_some() {
        return forbidden("a restricted token cannot answer invitations");
    }
    let ctx = sc.authentication_context();
    if ctx.is_delegated()
        || !ctx
            .methods()
            .iter()
            .all(|m| ACCEPT_METHODS.contains(&m.as_str()))
    {
        return forbidden("only a fresh interactive login may answer an invitation");
    }
    // No token, no issue time: fail closed.
    let fresh = sc
        .token()
        .is_some_and(|t| now - *t.issued_at() <= Duration::seconds(max_auth_age_secs));
    if !fresh {
        return forbidden("the login is too old; authenticate again to answer the invitation");
    }
    Ok(Acceptor {
        user: UserRef {
            issuer: LOCAL_ISSUER.to_string(),
            user_id: sc.principal().get_user_id(),
        },
    })
}

/// Whether `acceptor` satisfies the invitee constraint (ADR 0046 §3, §4
/// step 3). A link-only invitation names nobody. An email constraint needs the
/// system-controlled `verified_email` attribute of §4a, which does not exist
/// yet, so it fails closed.
fn invitee_matches(
    invitee: &InviteeHint,
    acceptor: &Acceptor,
) -> Result<(), InvitationProviderError> {
    match invitee {
        InviteeHint::LinkOnly => Ok(()),
        InviteeHint::User { user } if *user == acceptor.user => Ok(()),
        InviteeHint::User { .. } => Err(InvitationProviderError::Forbidden(
            "the invitation is addressed to another user".to_string(),
        )),
        InviteeHint::Email { .. } => Err(InvitationProviderError::Forbidden(
            "email-constrained invitations cannot be answered until a verified email is \
             available for the user"
                .to_string(),
        )),
    }
}

/// The existing-assignment form of a grant about to be created.
fn assignment_for_check(create: &AssignmentCreate) -> Assignment {
    Assignment {
        actor_id: create.actor_id.clone(),
        role_id: create.role_id.clone(),
        role_name: None,
        target_id: create.target_id.clone(),
        r#type: create.r#type.clone(),
        inherited: false,
        implied_via: None,
    }
}

/// Assignment type and target of an offered role grant.
fn grant_targets(
    domain_id: &str,
    grants: &[InvitationGrant],
) -> Vec<(AssignmentType, String, String)> {
    let mut out = Vec::new();
    for grant in grants {
        match grant {
            InvitationGrant::Domain { role_ids } => out.extend(
                role_ids
                    .iter()
                    .map(|r| (AssignmentType::UserDomain, domain_id.to_string(), r.clone())),
            ),
            InvitationGrant::Project {
                project_id,
                role_ids,
            } => out.extend(
                role_ids
                    .iter()
                    .map(|r| (AssignmentType::UserProject, project_id.clone(), r.clone())),
            ),
            // Rejected at create; nothing to write.
            InvitationGrant::Group { .. } => {}
        }
    }
    out
}

/// Report a lapsed pending invitation as expired, which is what it is,
/// whether or not a sweep has persisted the transition yet.
fn with_effective_state(mut invitation: Invitation, now: chrono::DateTime<Utc>) -> Invitation {
    if invitation.is_expired(now) {
        invitation.state = InvitationState::Expired;
        invitation.ended_at.get_or_insert(invitation.expires_at);
    }
    invitation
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

impl InvitationService {
    /// Write the offered grants for the claimant, then mark the invitation
    /// accepted. Idempotent: an equal assignment counts as done, so a repeat
    /// after a partial failure, or by the janitor, grants nothing twice.
    async fn finish_accept(
        &self,
        state: &ServiceState,
        claimed: Invitation,
    ) -> Result<Invitation, InvitationProviderError> {
        let internal = ExecutionContext::internal(state);
        let claimant = claimed.accepted_by.clone().ok_or_else(|| {
            InvitationProviderError::Conflict("the invitation has no claimant".to_string())
        })?;
        let acceptor = Acceptor { user: claimant };
        // Grants are idempotent: an equal assignment counts as done.
        for (r#type, target_id, role_id) in grant_targets(&claimed.domain_id, &claimed.grants) {
            let assignment = AssignmentCreateBuilder::default()
                .actor_id(acceptor.user.user_id.clone())
                .role_id(role_id)
                .target_id(target_id)
                .r#type(r#type)
                .inherited(false)
                .build()
                .map_err(|e| InvitationProviderError::Provider(e.to_string()))?;
            let exists = state
                .provider
                .get_assignment_provider()
                .check_grant(&internal, &assignment_for_check(&assignment))
                .await
                .map_err(|e| InvitationProviderError::Provider(e.to_string()))?;
            if !exists {
                state
                    .provider
                    .get_assignment_provider()
                    .create_grant(&internal, assignment)
                    .await
                    .map_err(|e| InvitationProviderError::Provider(e.to_string()))?;
            }
        }

        let done = claimed
            .transition(InvitationState::Accepted, Utc::now())
            .ok_or_else(|| {
                InvitationProviderError::Conflict("the invitation changed concurrently".into())
            })?;
        self.backend_driver.update_invitation(state, done).await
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
        let (enabled, max_pending) = {
            let config = state.config_manager.config.read().await;
            (
                config.invitations.enabled,
                config.invitations.max_pending_per_domain,
            )
        };
        if !enabled {
            return Err(InvitationProviderError::Forbidden(
                "invitations are not enabled".to_string(),
            ));
        }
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
        if max_auth_age <= 0 || max_auth_age > MAX_MAX_AUTH_AGE_SECS {
            return Err(InvitationProviderError::Validation(format!(
                "max_auth_age_secs must be between 1 and {MAX_MAX_AUTH_AGE_SECS}"
            )));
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

        // Soft limit: the count and the create are separate steps, so
        // concurrent creates can overshoot slightly. Lapsed invitations that
        // are still stored as pending do not count.
        let now = Utc::now();
        let pending = self
            .backend_driver
            .list_invitations(
                state,
                &InvitationListParameters {
                    domain_id: Some(data.domain_id.clone()),
                    state: Some(InvitationState::Pending),
                    ..Default::default()
                },
            )
            .await?
            .iter()
            .filter(|i| i.is_acceptable(now))
            .count() as u64;
        if pending >= max_pending {
            return Err(InvitationProviderError::Validation(format!(
                "the domain has reached its limit of {max_pending} pending invitations"
            )));
        }

        // The inviter must be allowed to make this offer (ADR 0046 §5).
        ensure_offer_allowed(state, &inviter, &data.domain_id, &data.grants).await?;

        let invitee = match data.invitee {
            InviteeCreate::Email { email } => {
                if !is_plausible_email(&email) {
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
        let now = Utc::now();
        Ok(self
            .backend_driver
            .get_invitation(ctx.state(), domain_id, id)
            .await?
            .map(|i| with_effective_state(i, now)))
    }

    #[tracing::instrument(name = "provider.invitation.list", level = "debug", skip_all)]
    async fn list_invitations<'a>(
        &self,
        ctx: &ExecutionContext<'a>,
        params: &InvitationListParameters,
    ) -> Result<Vec<Invitation>, InvitationProviderError> {
        let now = Utc::now();
        let mut found: Vec<Invitation> = self
            .backend_driver
            .list_invitations(ctx.state(), params)
            .await?
            .into_iter()
            .map(|i| with_effective_state(i, now))
            .collect();
        // A lapsed invitation is stored as pending until a sweep ends it.
        if params.state == Some(InvitationState::Pending) {
            found.retain(|i| i.state == InvitationState::Pending);
        }
        Ok(found)
    }

    #[tracing::instrument(
        name = "provider.invitation.list_for_invitee",
        level = "debug",
        skip_all
    )]
    async fn list_invitations_for_invitee<'a>(
        &self,
        ctx: &ExecutionContext<'a>,
    ) -> Result<Vec<Invitation>, InvitationProviderError> {
        let sc = ctx.ctx().ok_or_else(|| {
            InvitationProviderError::Forbidden("an authenticated user is required".to_string())
        })?;
        if !matches!(sc.principal().identity, IdentityInfo::User(_)) {
            return Err(InvitationProviderError::Forbidden(
                "invitations can only be listed by users".to_string(),
            ));
        }
        let me = UserRef {
            issuer: LOCAL_ISSUER.to_string(),
            user_id: sc.principal().get_user_id(),
        };
        let now = Utc::now();
        Ok(self
            .backend_driver
            .list_invitations_for_user(ctx.state(), &me)
            .await?
            .into_iter()
            .map(|i| with_effective_state(i, now))
            .collect())
    }

    #[tracing::instrument(name = "provider.invitation.accept", level = "debug", skip_all)]
    async fn accept_invitation<'a>(
        &self,
        ctx: &ExecutionContext<'a>,
        token: &'a str,
    ) -> Result<Invitation, InvitationProviderError> {
        let state = ctx.state();
        let internal = ExecutionContext::internal(state);
        let sc = ctx.ctx().ok_or_else(|| {
            InvitationProviderError::Forbidden("an authenticated user is required".to_string())
        })?;
        let enabled = state.config_manager.config.read().await.invitations.enabled;
        if !enabled {
            return Err(InvitationProviderError::Forbidden(
                "invitations are not enabled".to_string(),
            ));
        }

        // Look the invitation up by the token hash; the stored hash is
        // compared again in constant time.
        let hash = token_hash(token);
        let invitation = self
            .backend_driver
            .get_invitation_by_token_hash(state, &hash)
            .await?
            .filter(|i| bool::from(i.token_hash.ct_eq(&hash)))
            .ok_or_else(|| InvitationProviderError::NotFound("invitation".to_string()))?;
        let now = Utc::now();
        let acceptor = authenticate_acceptor(sc, invitation.max_auth_age_secs, now)?;

        // A repeated accept by the principal who holds the claim finishes any
        // outstanding work and never grants twice.
        let resumed = match invitation.state {
            InvitationState::Accepted | InvitationState::Accepting
                if invitation.accepted_by.as_ref() == Some(&acceptor.user) =>
            {
                true
            }
            InvitationState::Pending if invitation.is_acceptable(now) => false,
            _ => {
                return Err(InvitationProviderError::Conflict(
                    "the invitation can no longer be accepted".to_string(),
                ));
            }
        };
        if invitation.state == InvitationState::Accepted {
            return Ok(invitation);
        }
        if !resumed {
            invitee_matches(&invitation.invitee, &acceptor)?;
            if invitation.invited_by == acceptor.user {
                return Err(InvitationProviderError::Forbidden(
                    "an invitation cannot be accepted by its inviter".to_string(),
                ));
            }
            // The inviter's authority is judged now, not at creation. A
            // tightened rule or a lost role ends the invitation.
            let inviter_ok = state
                .provider
                .get_identity_provider()
                .get_user(&internal, &invitation.invited_by.user_id)
                .await
                .map_err(|e| InvitationProviderError::Provider(e.to_string()))?
                .is_some_and(|u| u.enabled);
            let still_allowed = inviter_ok
                && ensure_offer_allowed(
                    state,
                    &invitation.invited_by.user_id,
                    &invitation.domain_id,
                    &invitation.grants,
                )
                .await
                .is_ok();
            let domain_enabled = state
                .provider
                .get_resource_provider()
                .get_domain(&internal, &invitation.domain_id)
                .await
                .map_err(|e| InvitationProviderError::Provider(e.to_string()))?
                .is_some_and(|d| d.enabled);
            if !still_allowed || !domain_enabled {
                if let Some(revoked) = invitation.clone().transition(InvitationState::Revoked, now)
                {
                    // Best effort: a concurrent answer wins.
                    let _ = self.backend_driver.update_invitation(state, revoked).await;
                }
                return Err(InvitationProviderError::Conflict(
                    "the invitation is no longer valid".to_string(),
                ));
            }
        }

        let event = invitation_event(
            Operation::Other("accept".to_string()),
            &invitation.domain_id,
            &invitation.id,
        );
        let op = async {
            // Claim: a compare-and-set from pending to accepting. A second
            // caller loses with a conflict.
            let claimed = if resumed {
                invitation.clone()
            } else {
                let mut next = invitation
                    .clone()
                    .transition(InvitationState::Accepting, now)
                    .ok_or_else(|| {
                        InvitationProviderError::Conflict(
                            "the invitation can no longer be accepted".to_string(),
                        )
                    })?;
                next.accepted_by = Some(acceptor.user.clone());
                next.claimed_at = Some(now);
                self.backend_driver.update_invitation(state, next).await?
            };

            self.finish_accept(state, claimed).await
        };
        crate::audited_if_ctx! {
            ctx: ctx,
            event: event,
            operation: op,
            on_audit_error: |_: AuditDispatchError| InvitationProviderError::Provider(
                "audit dispatch failed; operation not performed".to_string()
            ),
        }
    }

    #[tracing::instrument(name = "provider.invitation.decline", level = "debug", skip_all)]
    async fn decline_invitation<'a>(
        &self,
        ctx: &ExecutionContext<'a>,
        token: &'a str,
    ) -> Result<Invitation, InvitationProviderError> {
        let state = ctx.state();
        let sc = ctx.ctx().ok_or_else(|| {
            InvitationProviderError::Forbidden("an authenticated user is required".to_string())
        })?;
        let hash = token_hash(token);
        let invitation = self
            .backend_driver
            .get_invitation_by_token_hash(state, &hash)
            .await?
            .filter(|i| bool::from(i.token_hash.ct_eq(&hash)))
            .ok_or_else(|| InvitationProviderError::NotFound("invitation".to_string()))?;
        let now = Utc::now();
        let acceptor = authenticate_acceptor(sc, invitation.max_auth_age_secs, now)?;
        // A link-only invitation names nobody, so nobody may decline it; it
        // ends by expiry or revocation (ADR 0046 §2).
        if invitation.invitee == InviteeHint::LinkOnly {
            return Err(InvitationProviderError::Forbidden(
                "a link-only invitation cannot be declined".to_string(),
            ));
        }
        invitee_matches(&invitation.invitee, &acceptor)?;
        if !invitation.is_acceptable(now) {
            return Err(InvitationProviderError::Conflict(
                "only a pending invitation can be declined".to_string(),
            ));
        }
        let declined = invitation
            .clone()
            .transition(InvitationState::Declined, now)
            .ok_or_else(|| {
                InvitationProviderError::Conflict(
                    "only a pending invitation can be declined".into(),
                )
            })?;
        let op = async { self.backend_driver.update_invitation(state, declined).await };
        crate::audited_if_ctx! {
            ctx: ctx,
            event: invitation_event(
                Operation::Other("decline".to_string()),
                &invitation.domain_id,
                &invitation.id,
            ),
            operation: op,
            on_audit_error: |_: AuditDispatchError| InvitationProviderError::Provider(
                "audit dispatch failed; operation not performed".to_string()
            ),
        }
    }

    #[tracing::instrument(name = "provider.invitation.preview", level = "debug", skip_all)]
    async fn preview_invitation<'a>(
        &self,
        ctx: &ExecutionContext<'a>,
        token: &'a str,
    ) -> Result<InvitationPreview, InvitationProviderError> {
        let state = ctx.state();
        let internal = ExecutionContext::internal(state);
        let enabled = state.config_manager.config.read().await.invitations.enabled;
        let not_found = || InvitationProviderError::NotFound("invitation".to_string());
        if !enabled {
            return Err(not_found());
        }
        let hash = token_hash(token);
        let invitation = self
            .backend_driver
            .get_invitation_by_token_hash(state, &hash)
            .await?
            .filter(|i| bool::from(i.token_hash.ct_eq(&hash)))
            .filter(|i| i.is_acceptable(Utc::now()))
            .ok_or_else(not_found)?;

        let domain = state
            .provider
            .get_resource_provider()
            .get_domain(&internal, &invitation.domain_id)
            .await
            .map_err(|e| InvitationProviderError::Provider(e.to_string()))?
            .filter(|d| d.enabled)
            .ok_or_else(not_found)?;
        let mut role_names = BTreeSet::new();
        for (_, _, role_id) in grant_targets(&invitation.domain_id, &invitation.grants) {
            let role = state
                .provider
                .get_role_provider()
                .get_role(&internal, &role_id)
                .await
                .map_err(|e| InvitationProviderError::Provider(e.to_string()))?;
            role_names.insert(role.map_or(role_id, |r| r.name));
        }
        Ok(InvitationPreview {
            domain_name: domain.name,
            role_names: role_names.into_iter().collect(),
            expires_at: invitation.expires_at,
        })
    }

    #[tracing::instrument(name = "provider.invitation.sweep", level = "debug", skip_all)]
    async fn sweep_invitations<'a>(
        &self,
        ctx: &ExecutionContext<'a>,
    ) -> Result<InvitationSweepReport, InvitationProviderError> {
        let state = ctx.state();
        let (retention, timeout) = {
            let config = state.config_manager.config.read().await;
            (
                config.invitations.retention,
                config.invitations.accepting_timeout,
            )
        };
        let to_duration = |secs: u64| {
            i64::try_from(secs)
                .ok()
                .and_then(Duration::try_seconds)
                .unwrap_or(Duration::MAX)
        };
        let (retention, timeout) = (to_duration(retention), to_duration(timeout));
        let now = Utc::now();

        let mut report = InvitationSweepReport::default();
        for invitation in self
            .backend_driver
            .list_invitations(state, &InvitationListParameters::default())
            .await?
        {
            let (domain_id, id) = (invitation.domain_id.clone(), invitation.id.clone());
            let result = if invitation.is_expired(now) {
                // The end time is the expiry, not the sweep time.
                match invitation.transition(InvitationState::Expired, now) {
                    Some(mut expired) => {
                        expired.ended_at = Some(expired.expires_at);
                        self.backend_driver
                            .update_invitation(state, expired)
                            .await
                            .map(|_| report.expired += 1)
                    }
                    None => continue,
                }
            } else if invitation.state == InvitationState::Accepting
                && invitation
                    .claimed_at
                    .is_some_and(|c| c.checked_add_signed(timeout).is_some_and(|t| t <= now))
            {
                // A half-applied accept is completed, never undone: the
                // principal was verified before the claim (ADR 0046 §4).
                self.finish_accept(state, invitation)
                    .await
                    .map(|_| report.completed += 1)
            } else if invitation.is_sweepable(now, retention) {
                self.backend_driver
                    .delete_invitation(state, &domain_id, &id)
                    .await
                    .map(|()| report.deleted += 1)
            } else {
                continue;
            };
            if let Err(e) = result {
                tracing::warn!(invitation_id = %id, error = %e, "invitation sweep: write failed");
                report.errors += 1;
            }
        }
        Ok(report)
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
        if current.is_expired(Utc::now()) {
            return Err(InvitationProviderError::Conflict(
                "the invitation has expired".into(),
            ));
        }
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
    use openstack_keystone_core_types::auth::AuthenticationContext;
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
            role_name: Some(role_id.into()),
            target_id: target.into(),
            r#type,
            inherited: false,
            implied_via: None,
        }
    }

    /// State where domain `d1` is enabled, project `p1` belongs to it, and the
    /// caller holds `manager` on the domain and `member` on the project.
    async fn state() -> ServiceState {
        state_with(
            vec![
                assignment("manager", "d1", AssignmentType::UserDomain),
                assignment("member", "d1", AssignmentType::UserDomain),
            ],
            1000,
        )
        .await
    }

    /// Like [`state`], with the caller's domain assignments and the pending
    /// cap given.
    async fn state_with(domain_roles: Vec<Assignment>, max_pending: u64) -> ServiceState {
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
        assign
            .expect_list_role_assignments()
            .returning(move |_, q| {
                Ok(if q.project_id.is_some() {
                    vec![assignment("member", "p1", AssignmentType::UserProject)]
                } else {
                    domain_roles.clone()
                })
            });
        let mut config = openstack_keystone_config::Config::default();
        config.invitations.enabled = true;
        config.invitations.max_pending_per_domain = max_pending;
        get_mocked_state(
            Some(config),
            Some(
                Provider::mocked_builder()
                    .mock_resource(resource)
                    .mock_assignment(assign),
            ),
        )
        .await
    }

    fn pending_stub() -> Invitation {
        Invitation {
            id: "i0".into(),
            version: 1,
            domain_id: "d1".into(),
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
        }
    }

    fn service() -> InvitationService {
        let mut backend = MockInvitationBackend::new();
        backend.expect_create_invitation().returning(|_, i| Ok(i));
        backend.expect_update_invitation().returning(|_, i| Ok(i));
        backend
            .expect_list_invitations()
            .returning(|_, _| Ok(vec![]));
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
                    vec![domain_grant("member")],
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
        // A domain manager may offer their domain roles on a project of the
        // domain, but not a role they hold nowhere.
        let project = |role: &str| {
            create(
                vec![InvitationGrant::Project {
                    project_id: "p1".into(),
                    role_ids: vec![role.into()],
                }],
                InviteeCreate::LinkOnly,
            )
        };
        assert!(
            service()
                .create_invitation(&ctx, project("member"))
                .await
                .is_ok()
        );
        let err = service().create_invitation(&ctx, project("admin")).await;
        assert!(matches!(err, Err(InvitationProviderError::Validation(_))));
    }

    #[tokio::test]
    async fn test_manager_cannot_offer_manager_but_admin_can() {
        let state = state().await;
        let v = vsc(AuthenticationContext::Password);
        let ctx = ExecutionContext::from_auth(&state, &v);
        let err = service()
            .create_invitation(
                &ctx,
                create(vec![domain_grant("manager")], InviteeCreate::LinkOnly),
            )
            .await;
        assert!(matches!(err, Err(InvitationProviderError::Forbidden(_))));

        let state = state_with(
            vec![
                assignment("admin", "d1", AssignmentType::UserDomain),
                assignment("manager", "d1", AssignmentType::UserDomain),
            ],
            1000,
        )
        .await;
        let ctx = ExecutionContext::from_auth(&state, &v);
        assert!(
            service()
                .create_invitation(
                    &ctx,
                    create(vec![domain_grant("manager")], InviteeCreate::LinkOnly)
                )
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn test_create_requires_manager_or_admin_on_the_domain() {
        // A plain member of the domain cannot invite, even at their own role.
        let state = state_with(
            vec![assignment("member", "d1", AssignmentType::UserDomain)],
            1000,
        )
        .await;
        let v = vsc(AuthenticationContext::Password);
        let ctx = ExecutionContext::from_auth(&state, &v);
        let err = service()
            .create_invitation(
                &ctx,
                create(vec![domain_grant("member")], InviteeCreate::LinkOnly),
            )
            .await;
        assert!(matches!(err, Err(InvitationProviderError::Forbidden(_))));
    }

    #[tokio::test]
    async fn test_create_disabled_and_pending_cap() {
        let v = vsc(AuthenticationContext::Password);
        let data = || create(vec![domain_grant("manager")], InviteeCreate::LinkOnly);
        // Disabled by default.
        let off = get_mocked_state(None, None).await;
        let ctx = ExecutionContext::from_auth(&off, &v);
        let err = service().create_invitation(&ctx, data()).await;
        assert!(matches!(err, Err(InvitationProviderError::Forbidden(_))));
        // Cap reached: the backend reports one pending invitation, cap is 1.
        let state = state_with(
            vec![assignment("manager", "d1", AssignmentType::UserDomain)],
            1,
        )
        .await;
        let ctx = ExecutionContext::from_auth(&state, &v);
        let mut backend = MockInvitationBackend::new();
        backend
            .expect_list_invitations()
            .returning(|_, _| Ok(vec![pending_stub()]));
        let svc = InvitationService {
            backend_driver: Arc::new(backend),
        };
        let err = svc.create_invitation(&ctx, data()).await;
        assert!(matches!(err, Err(InvitationProviderError::Validation(_))));
    }

    #[test]
    fn test_email_plausibility() {
        for ok in ["a@b.co", " A@Example.com "] {
            assert!(is_plausible_email(ok), "{ok}");
        }
        for bad in [
            "", "nope", "@b.co", "a@b", "a@@b.co", "a b@c.de", "a@.co", "a@b.",
        ] {
            assert!(!is_plausible_email(bad), "{bad}");
        }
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

    // ---- accept and decline ----

    use std::sync::Mutex;
    use std::sync::atomic::{AtomicUsize, Ordering};

    use openstack_keystone_core_types::identity::UserResponseBuilder;
    use openstack_keystone_core_types::token::{FernetToken, UnscopedPayload};

    use crate::identity::MockIdentityProvider;

    const TOKEN: &str = "the-token";

    /// Security context of `user` whose login happened `age_secs` ago.
    fn login(user: &str, auth: AuthenticationContext, age_secs: i64) -> ValidatedSecurityContext {
        let mut token = FernetToken::Unscoped(UnscopedPayload {
            user_id: user.into(),
            ..Default::default()
        });
        token.set_issued_at(Utc::now() - Duration::seconds(age_secs));
        ValidatedSecurityContext::test_new(
            SecurityContextTestingBuilder::default()
                .authentication_context(auth)
                .principal(PrincipalInfo {
                    identity: IdentityInfo::User(UserIdentityInfo {
                        user_id: user.to_string(),
                        user: None,
                        user_core: None,
                        user_domain: None,
                        user_groups: Vec::new(),
                    }),
                })
                .token(token)
                .build(),
        )
    }

    fn offer() -> Invitation {
        let mut i = pending_stub();
        i.token_hash = token_hash(TOKEN);
        i.grants = vec![InvitationGrant::Domain {
            role_ids: vec!["member".into()],
        }];
        i
    }

    /// Counters of the grants written and the states the backend stored.
    #[derive(Default, Clone)]
    struct Seen {
        grants: Arc<AtomicUsize>,
        states: Arc<Mutex<Vec<InvitationState>>>,
    }

    /// State where inviter `u1` holds `inviter_roles` on `d1`, is `enabled`,
    /// and the `existing` assignments are already in place.
    async fn accept_state(
        inviter_roles: Vec<Assignment>,
        inviter_enabled: bool,
        already_assigned: bool,
        seen: &Seen,
    ) -> ServiceState {
        let mut resource = MockResourceProvider::default();
        resource.expect_get_domain().returning(|_, id| {
            Ok(Some(Domain {
                id: id.to_string(),
                enabled: true,
                name: "d1".into(),
                ..Default::default()
            }))
        });
        let mut assign = MockAssignmentProvider::default();
        assign
            .expect_list_role_assignments()
            .returning(move |_, _| Ok(inviter_roles.clone()));
        assign
            .expect_check_grant()
            .returning(move |_, _| Ok(already_assigned));
        let grants = seen.grants.clone();
        assign.expect_create_grant().returning(move |_, c| {
            grants.fetch_add(1, Ordering::SeqCst);
            Ok(assignment(&c.role_id, &c.target_id, c.r#type))
        });
        let mut identity = MockIdentityProvider::default();
        identity.expect_get_user().returning(move |_, id| {
            Ok(Some(
                UserResponseBuilder::default()
                    .id(id)
                    .name(id)
                    .domain_id("d1")
                    .enabled(inviter_enabled)
                    .options(openstack_keystone_core_types::identity::UserOptions::default())
                    .build()
                    .unwrap(),
            ))
        });
        let mut config = openstack_keystone_config::Config::default();
        config.invitations.enabled = true;
        get_mocked_state(
            Some(config),
            Some(
                Provider::mocked_builder()
                    .mock_resource(resource)
                    .mock_assignment(assign)
                    .mock_identity(identity),
            ),
        )
        .await
    }

    fn manager_roles() -> Vec<Assignment> {
        vec![
            assignment("manager", "d1", AssignmentType::UserDomain),
            assignment("admin", "d1", AssignmentType::UserDomain),
            assignment("member", "d1", AssignmentType::UserDomain),
        ]
    }

    fn accept_service(stored: Option<Invitation>, seen: &Seen) -> InvitationService {
        let mut backend = MockInvitationBackend::new();
        backend
            .expect_get_invitation_by_token_hash()
            .returning(move |_, _| Ok(stored.clone()));
        let states = seen.states.clone();
        backend.expect_update_invitation().returning(move |_, i| {
            if let Ok(mut states) = states.lock() {
                states.push(i.state);
            }
            Ok(i)
        });
        InvitationService {
            backend_driver: Arc::new(backend),
        }
    }

    #[tokio::test]
    async fn test_accept_writes_grants_once_and_claims() {
        let seen = Seen::default();
        let state = accept_state(manager_roles(), true, false, &seen).await;
        let v = login("u2", AuthenticationContext::Password, 5);
        let ctx = ExecutionContext::from_auth(&state, &v);
        let out = accept_service(Some(offer()), &seen)
            .accept_invitation(&ctx, TOKEN)
            .await;
        let out = out.unwrap();
        assert_eq!(out.state, InvitationState::Accepted);
        assert_eq!(out.accepted_by.map(|u| u.user_id), Some("u2".to_string()));
        assert_eq!(seen.grants.load(Ordering::SeqCst), 1);
        // Claim first, then done.
        assert_eq!(
            *seen.states.lock().unwrap(),
            [InvitationState::Accepting, InvitationState::Accepted]
        );
    }

    #[tokio::test]
    async fn test_accept_rejects_stale_and_non_interactive_logins() {
        let seen = Seen::default();
        let state = accept_state(manager_roles(), true, false, &seen).await;
        let svc = accept_service(Some(offer()), &seen);
        for (auth, age) in [
            // Older than max_auth_age.
            (AuthenticationContext::Password, 3600),
            (AuthenticationContext::Admin, 5),
            (AuthenticationContext::Ec2Credential, 5),
        ] {
            let v = login("u2", auth, age);
            let ctx = ExecutionContext::from_auth(&state, &v);
            let err = svc.accept_invitation(&ctx, TOKEN).await;
            assert!(matches!(err, Err(InvitationProviderError::Forbidden(_))));
        }
        // An unauthenticated caller and an unknown token.
        let internal = ExecutionContext::internal(&state);
        assert!(matches!(
            svc.accept_invitation(&internal, TOKEN).await,
            Err(InvitationProviderError::Forbidden(_))
        ));
        let none = accept_service(None, &seen);
        let v = login("u2", AuthenticationContext::Password, 5);
        let ctx = ExecutionContext::from_auth(&state, &v);
        assert!(matches!(
            none.accept_invitation(&ctx, "nope").await,
            Err(InvitationProviderError::NotFound(_))
        ));
        assert_eq!(seen.grants.load(Ordering::SeqCst), 0);
        assert!(seen.states.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_accept_enforces_the_invitee_constraint() {
        let seen = Seen::default();
        let state = accept_state(manager_roles(), true, false, &seen).await;
        let named = |user: &str| {
            let mut i = offer();
            i.invitee = InviteeHint::User {
                user: UserRef {
                    issuer: LOCAL_ISSUER.into(),
                    user_id: user.into(),
                },
            };
            i
        };
        let v = login("u2", AuthenticationContext::Password, 5);
        let ctx = ExecutionContext::from_auth(&state, &v);
        // Addressed to someone else.
        let err = accept_service(Some(named("u3")), &seen)
            .accept_invitation(&ctx, TOKEN)
            .await;
        assert!(matches!(err, Err(InvitationProviderError::Forbidden(_))));
        // Email constraints fail closed until a verified email exists.
        let mut email = offer();
        email.invitee = InviteeHint::Email {
            email_hash: "ab".into(),
        };
        let err = accept_service(Some(email), &seen)
            .accept_invitation(&ctx, TOKEN)
            .await;
        assert!(matches!(err, Err(InvitationProviderError::Forbidden(_))));
        // The inviter cannot accept their own invitation.
        let v1 = login("u1", AuthenticationContext::Password, 5);
        let ctx1 = ExecutionContext::from_auth(&state, &v1);
        let err = accept_service(Some(offer()), &seen)
            .accept_invitation(&ctx1, TOKEN)
            .await;
        assert!(matches!(err, Err(InvitationProviderError::Forbidden(_))));
        assert_eq!(seen.grants.load(Ordering::SeqCst), 0);
        // The named user can.
        let ok = accept_service(Some(named("u2")), &seen)
            .accept_invitation(&ctx, TOKEN)
            .await;
        assert_eq!(ok.unwrap().state, InvitationState::Accepted);
    }

    #[tokio::test]
    async fn test_accept_revokes_when_the_inviter_lost_authority() {
        for (roles, enabled) in [
            (
                vec![assignment("member", "d1", AssignmentType::UserDomain)],
                true,
            ),
            (manager_roles(), false),
        ] {
            let seen = Seen::default();
            let state = accept_state(roles, enabled, false, &seen).await;
            let v = login("u2", AuthenticationContext::Password, 5);
            let ctx = ExecutionContext::from_auth(&state, &v);
            let err = accept_service(Some(offer()), &seen)
                .accept_invitation(&ctx, TOKEN)
                .await;
            assert!(matches!(err, Err(InvitationProviderError::Conflict(_))));
            assert_eq!(seen.grants.load(Ordering::SeqCst), 0);
            assert_eq!(*seen.states.lock().unwrap(), [InvitationState::Revoked]);
        }
    }

    #[tokio::test]
    async fn test_accept_rejects_ended_and_expired_invitations() {
        let seen = Seen::default();
        let state = accept_state(manager_roles(), true, false, &seen).await;
        let v = login("u2", AuthenticationContext::Password, 5);
        let ctx = ExecutionContext::from_auth(&state, &v);
        for end in [InvitationState::Revoked, InvitationState::Declined] {
            let mut i = offer();
            i.state = end;
            let err = accept_service(Some(i), &seen)
                .accept_invitation(&ctx, TOKEN)
                .await;
            assert!(matches!(err, Err(InvitationProviderError::Conflict(_))));
        }
        let mut lapsed = offer();
        lapsed.expires_at = Utc::now() - Duration::seconds(1);
        let err = accept_service(Some(lapsed), &seen)
            .accept_invitation(&ctx, TOKEN)
            .await;
        assert!(matches!(err, Err(InvitationProviderError::Conflict(_))));
        // Someone else's claim is not resumable.
        let mut claimed = offer();
        claimed.state = InvitationState::Accepting;
        claimed.accepted_by = Some(UserRef {
            issuer: LOCAL_ISSUER.into(),
            user_id: "u3".into(),
        });
        let err = accept_service(Some(claimed), &seen)
            .accept_invitation(&ctx, TOKEN)
            .await;
        assert!(matches!(err, Err(InvitationProviderError::Conflict(_))));
        assert_eq!(seen.grants.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_accept_resumes_own_claim_without_double_grant() {
        // Claimed by u2 earlier; the grant exists already.
        let seen = Seen::default();
        let state = accept_state(manager_roles(), true, true, &seen).await;
        let mut claimed = offer();
        claimed.state = InvitationState::Accepting;
        claimed.version = 2;
        claimed.accepted_by = Some(UserRef {
            issuer: LOCAL_ISSUER.into(),
            user_id: "u2".into(),
        });
        let v = login("u2", AuthenticationContext::Password, 5);
        let ctx = ExecutionContext::from_auth(&state, &v);
        let out = accept_service(Some(claimed.clone()), &seen)
            .accept_invitation(&ctx, TOKEN)
            .await;
        assert_eq!(out.unwrap().state, InvitationState::Accepted);
        assert_eq!(seen.grants.load(Ordering::SeqCst), 0);
        assert_eq!(*seen.states.lock().unwrap(), [InvitationState::Accepted]);
        // A repeat after completion is a no-op returning the record.
        let seen = Seen::default();
        let mut done = claimed;
        done.state = InvitationState::Accepted;
        let again = accept_service(Some(done), &seen)
            .accept_invitation(&ctx, TOKEN)
            .await;
        assert_eq!(again.unwrap().state, InvitationState::Accepted);
        assert!(seen.states.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn test_decline_only_by_the_named_invitee() {
        let seen = Seen::default();
        let state = accept_state(manager_roles(), true, false, &seen).await;
        let v = login("u2", AuthenticationContext::Password, 5);
        let ctx = ExecutionContext::from_auth(&state, &v);
        // Link-only cannot be declined.
        let err = accept_service(Some(offer()), &seen)
            .decline_invitation(&ctx, TOKEN)
            .await;
        assert!(matches!(err, Err(InvitationProviderError::Forbidden(_))));
        let mut named = offer();
        named.invitee = InviteeHint::User {
            user: UserRef {
                issuer: LOCAL_ISSUER.into(),
                user_id: "u3".into(),
            },
        };
        let err = accept_service(Some(named.clone()), &seen)
            .decline_invitation(&ctx, TOKEN)
            .await;
        assert!(matches!(err, Err(InvitationProviderError::Forbidden(_))));
        named.invitee = InviteeHint::User {
            user: UserRef {
                issuer: LOCAL_ISSUER.into(),
                user_id: "u2".into(),
            },
        };
        let out = accept_service(Some(named), &seen)
            .decline_invitation(&ctx, TOKEN)
            .await;
        assert_eq!(out.unwrap().state, InvitationState::Declined);
        assert_eq!(seen.grants.load(Ordering::SeqCst), 0);
    }

    #[tokio::test]
    async fn test_sweep_expires_completes_and_deletes() {
        let seen = Seen::default();
        let state = accept_state(manager_roles(), true, false, &seen).await;

        let mut lapsed = offer();
        lapsed.id = "lapsed".into();
        lapsed.expires_at = Utc::now() - Duration::hours(1);
        let mut fresh = offer();
        fresh.id = "fresh".into();
        let mut stuck = offer();
        stuck.id = "stuck".into();
        stuck.state = InvitationState::Accepting;
        stuck.version = 2;
        stuck.claimed_at = Some(Utc::now() - Duration::hours(1));
        stuck.accepted_by = Some(UserRef {
            issuer: LOCAL_ISSUER.into(),
            user_id: "u2".into(),
        });
        let mut recent_claim = stuck.clone();
        recent_claim.id = "recent".into();
        recent_claim.claimed_at = Some(Utc::now());
        let mut old_end = offer();
        old_end.id = "old".into();
        old_end.state = InvitationState::Revoked;
        old_end.ended_at = Some(Utc::now() - Duration::days(91));
        let mut new_end = offer();
        new_end.id = "new".into();
        new_end.state = InvitationState::Declined;
        new_end.ended_at = Some(Utc::now() - Duration::days(1));

        let deleted = Arc::new(Mutex::new(Vec::<String>::new()));
        let mut backend = MockInvitationBackend::new();
        let all = vec![lapsed, fresh, stuck, recent_claim, old_end, new_end];
        backend
            .expect_list_invitations()
            .returning(move |_, _| Ok(all.clone()));
        let states = seen.states.clone();
        backend.expect_update_invitation().returning(move |_, i| {
            if let Ok(mut states) = states.lock() {
                states.push(i.state);
            }
            Ok(i)
        });
        let d = deleted.clone();
        backend
            .expect_delete_invitation()
            .returning(move |_, _, id| {
                if let Ok(mut d) = d.lock() {
                    d.push(id.to_string());
                }
                Ok(())
            });
        let svc = InvitationService {
            backend_driver: Arc::new(backend),
        };
        let report = svc
            .sweep_invitations(&ExecutionContext::internal(&state))
            .await
            .unwrap();
        assert_eq!(
            report,
            InvitationSweepReport {
                expired: 1,
                completed: 1,
                deleted: 1,
                errors: 0
            }
        );
        // Lapsed -> expired; stuck -> accepted with its grant written once;
        // only the old ended invitation is deleted.
        assert_eq!(
            *seen.states.lock().unwrap(),
            [InvitationState::Expired, InvitationState::Accepted]
        );
        assert_eq!(seen.grants.load(Ordering::SeqCst), 1);
        assert_eq!(*deleted.lock().unwrap(), ["old".to_string()]);
    }

    #[test]
    fn test_token_hash_is_stable_and_tokens_differ() {
        assert_eq!(token_hash("abc"), token_hash("abc"));
        assert_ne!(token_hash("abc"), token_hash("and"));
        assert_ne!(generate_token(), generate_token());
    }
}
