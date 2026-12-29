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
//! How the principal authenticated.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::iter::once;
use std::sync::Arc;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{DateTime, Utc};
use derive_builder::Builder;
use uuid::Uuid;

use crate::application_credential::ApplicationCredential;
use crate::auth::{AuthzInfo, PrincipalInfo};
use crate::error::BuilderError;
use crate::token::{FernetToken, TokenRestriction};
use crate::trust::Trust;

/// Authentication context.
///
/// # Security Note
///
/// Role information in AuthenticationContext represent original information of
/// the resource (application_credential, trust, etc), and **not** the effective
/// roles.
#[derive(Clone, Debug, PartialEq)]
pub enum AuthenticationContext {
    /// Admin SVID authenticated via admin interface.
    Admin,
    /// Login using application credentials.
    ApplicationCredential {
        /// Application credential.
        application_credential: ApplicationCredential,
        /// Original token with the ApplicationCredential payload type.
        token: Option<Arc<FernetToken>>,
    },
    /// Login using a signed EC2 request (`POST /v3/ec2tokens`, ADR 0019 §5),
    /// where the EC2 credential carries no delegation metadata. When the
    /// credential *was* created via a trust or application credential
    /// (`trust_id`/`app_cred_id` in its blob), the delegation metadata is
    /// passed through by using [`AuthenticationContext::Trust`] or
    /// [`AuthenticationContext::ApplicationCredential`] instead of this
    /// variant, so the existing bounded-object validation in
    /// `ValidatedSecurityContext::new_for_scope` applies unchanged.
    Ec2Credential,
    /// K8s Auth.
    K8s(K8sContext),
    /// Login via the unified mapping engine (virtual user).
    Mapping(crate::mapping::MappingContext),
    /// A user presenting their own `openstack:api` access token of the OAuth2
    /// provider as a bearer (ADR 0049 section 9). The token names the user and
    /// nothing else: no scope, no roles. Only the unscoped scope is allowed
    /// until the request names a target. Never decoded into a Keystone token.
    OAuth2AccessToken {
        /// Scopes granted to the client holding the token.
        scopes: Vec<String>,
    },
    /// Login using OIDC federation.
    Oidc {
        oidc: OidcContext,
        /// Original token with the Federated payload type.
        token: Option<Arc<FernetToken>>,
    },
    /// A delegatable service acting on a user's own token through an
    /// on-behalf-of exchange (ADR 0036 §6). The principal is the user. The
    /// chain keeps only the facts a decision needs from the subject's own
    /// authentication, so a hop token can be re-exchanged without the
    /// original context. Only produced by the exchange at the token
    /// endpoint, never decoded from a bearer token.
    OnBehalfOf {
        /// The service holding the exchanged token.
        actor: ActorInfo,
        /// The project of the subject's own delegation (an application
        /// credential), if it had one. A plain subject has no boundary.
        delegated_project_id: Option<String>,
        /// The roles of the subject's own delegation, if it had one.
        delegated_role_ids: Option<Vec<String>>,
        /// The application credential of the subject's own delegation, if
        /// it had one. Every hop checks it still exists and is unexpired.
        application_credential_id: Option<String>,
        /// Authentication methods of the subject, carried into `amr`.
        subject_methods: std::collections::BTreeSet<String>,
        /// When the user authenticated. Fixed for the whole chain.
        auth_time: DateTime<Utc>,
        /// Identifier of the user token that started the chain: revoking
        /// it ends the chain at the next hop (§6.3).
        root_jti: String,
        /// When the chain's root token expires, if the root is a JWT. The
        /// chain ends then: a JWT's revocation entry is swept at its own
        /// expiry, so a longer chain could outlive its revocation.
        root_exp: Option<i64>,
    },
    /// Login with password.
    Password,
    /// A delegatable service authenticated by its SPIFFE X.509-SVID on the
    /// internal interface, acting as itself (ADR 0036 §4.2: the grantee
    /// reading or revoking its own grants). The principal is the workload
    /// itself; only the unscoped scope is allowed.
    ServiceClient {
        /// The authenticated service.
        actor: ActorInfo,
    },
    /// A delegatable service acting for a user under a service grant (ADR
    /// 0036 §5). The principal is the grantor; the grant bounds the scope
    /// (its project only) and the roles (the grant's roles intersected
    /// with the grantor's live roles). Only produced by grant redemption at
    /// the token endpoint, never decoded from a bearer token.
    ServiceGrant {
        /// The redeemed grant; its `role_ids` may be narrowed by the
        /// redemption request.
        grant: crate::service_grant::ServiceGrant,
        /// The service presenting the grant.
        actor: ActorInfo,
    },
    /// Login using regular fernet/jwt token.
    Token(Arc<FernetToken>),
    /// Login using a TOTP passcode verified against a `type='totp'`
    /// credential (ADR 0019 §3).
    Totp,
    /// Login consuming the trust.
    Trust {
        trust: Trust,
        /// Original token with the Trust payload type.
        token: Option<Arc<FernetToken>>,
    },
    /// Login authenticated by a `mode = full_auth` dynamic auth plugin (ADR
    /// 0025 §4). The handle a plugin presented back via
    /// `Allow.resolved_identity` is deliberately not carried here - it's
    /// verified once, at dispatch time
    /// (`openstack_keystone_core::auth_plugin_auth::authenticate_via_wasm_plugin`),
    /// and expires with that invocation; by the time an
    /// `AuthenticationContext` exists, the real user is already resolved
    /// and there is nothing left to verify a handle against.
    WasmPlugin {
        /// The plugin's configured `[auth] methods` name. This is the only
        /// plugin-version-binding anchor carried here: the `FernetToken`
        /// payload cannot be extended with a per-plugin SHA-256 (its variant
        /// set is fixed and a `WasmPlugin` login mints an ordinary
        /// `DomainScope` token), so version binding is enforced at
        /// verification time by comparing the token's own `issued_at`
        /// against the plugin's configured `valid_since` (ADR 0025 §4
        /// "Plugin Version Binding"), keyed on this `plugin_name` - not by
        /// embedding and re-comparing a module hash.
        plugin_name: String,
        /// Extra claims the plugin's `authenticate` response attached,
        /// surfaced to policy as `plugin_claims.<plugin_name>.*`
        /// (`Credentials::plugin_claims`) - never a top-level,
        /// privilege-relevant field (ADR §7 "Response Payload Bounds").
        claims: HashMap<String, serde_json::Value>,
        /// Always `None` in Phase 1 PR 1.2 - no code path mints a
        /// `FernetToken::WasmPlugin` payload yet; that's PR 1.4's job. The
        /// field exists now so this variant already has its ADR-final
        /// shape and doesn't need a second breaking change later.
        token: Option<FernetToken>,
    },
    /// Login with WebauthN credentials.
    WebauthN,
}

/// A delegatable service acting in a delegation (ADR 0036 §5): the OAuth2
/// client it is registered as and the SPIFFE ID it authenticated with.
#[derive(Clone, Debug, PartialEq, Eq, serde::Deserialize, serde::Serialize)]
pub struct ActorInfo {
    /// Registered `client_id` of the service.
    pub client_id: String,
    /// SPIFFE ID of the presented X.509-SVID.
    pub spiffe_id: String,
}

/// K8s auth context.
#[derive(Builder, Clone, Debug, PartialEq)]
#[builder(build_fn(error = "BuilderError"))]
#[builder(setter(into, strip_option))]
pub struct K8sContext {
    /// Token restriction bound to the K8s auth role.
    pub token_restriction_id: String,
}

impl AuthenticationContext {
    /// Returns the canonical auth-method string for *this* authentication
    /// context (top-level variant only).
    ///
    /// Passed to the policy engine as `input.credentials.auth_type` so
    /// `.rego` rules can distinguish delegated authentication (trust,
    /// application credential) from direct authentication (password,
    /// token, TOTP, ...). Use [`Self::is_delegated`] rather than comparing
    /// this string directly, since a re-scoped [`Self::Token`] reports
    /// `"token"` here even when its underlying payload originated from a
    /// trust or application credential.
    #[must_use]
    pub fn auth_type(&self) -> Cow<'_, str> {
        match self {
            Self::Admin => Cow::Borrowed("admin"),
            Self::ApplicationCredential { .. } => Cow::Borrowed("application_credential"),
            Self::Ec2Credential => Cow::Borrowed("ec2credential"),
            Self::K8s(_) => Cow::Borrowed("k8s"),
            Self::Mapping(_) => Cow::Borrowed("mapped"),
            Self::OAuth2AccessToken { .. } => Cow::Borrowed("oauth2_access_token"),
            Self::Oidc { .. } => Cow::Borrowed("openid"),
            Self::OnBehalfOf { .. } => Cow::Borrowed("on_behalf_of"),
            Self::Password => Cow::Borrowed("password"),
            Self::ServiceGrant { .. } => Cow::Borrowed("service_grant"),
            Self::ServiceClient { .. } => Cow::Borrowed("service_client"),
            Self::Token(_) => Cow::Borrowed("token"),
            Self::Totp => Cow::Borrowed("totp"),
            Self::Trust { .. } => Cow::Borrowed("trust"),
            Self::WasmPlugin { plugin_name, .. } => Cow::Owned(plugin_name.clone()),
            Self::WebauthN => Cow::Borrowed("webauthn"),
        }
    }

    /// Returns `true` if this authentication is bound to a delegation
    /// (a trust or an application credential), either directly or carried
    /// forward through a re-scoped [`Self::Token`].
    ///
    /// # Security Note
    ///
    /// Delegated tokens are scoped to a single project at delegation time
    /// (OSSA-2026-015 / ADR 0019 §2). Resource authorization must check
    /// this flag alongside `project_id` so a delegated token cannot reach
    /// resources outside its delegation project just because a re-scope
    /// (`Self::Token`) hides the original delegated method behind
    /// `auth_type() == "token"`.
    #[must_use]
    pub fn is_delegated(&self) -> bool {
        matches!(
            self,
            Self::ApplicationCredential { .. } | Self::Trust { .. } | Self::ServiceGrant { .. }
        ) || matches!(self, Self::OnBehalfOf { .. })
            // An on-behalf-of token is held by a service, not by the user:
            // it is delegated even when the subject was a plain session, so
            // that policies bounding delegated callers (trusts, credentials,
            // EC2) apply to it (ADR 0036 §6.3).
            || self
            .methods()
            .iter()
            .any(|m| m == "trust" || m == "application_credential" || m == "service_grant")
    }

    /// Returns the authentication method names associated with this context.
    ///
    /// Each method name corresponds to a Keystone authentication mechanism
    /// (e.g., `"password"`, `"token"`, `"application_credential"`, `"openid"`,
    /// `"trust"`, `"webauthn"`, `"mapped"`).  When a token is used as the
    /// parent, the methods from the parent token are carried forward and
    /// `"token"` is added.
    ///
    /// # Returns
    ///
    /// A [`HashSet<String>`] of method name strings.
    #[must_use]
    pub fn methods(&self) -> HashSet<String> {
        match self {
            Self::Admin => once("admin".to_string()).collect(),
            Self::ApplicationCredential { .. } => {
                once("application_credential".to_string()).collect()
            }
            Self::Ec2Credential => once("ec2credential".to_string()).collect(),
            Self::K8s(_) => once("mapped".to_string()).collect(),
            Self::Mapping(_) => once("mapped".to_string()).collect(),
            Self::OAuth2AccessToken { .. } => once("oauth2_access_token".to_string()).collect(),
            Self::Oidc { .. } => once("openid".to_string()).collect(),
            // A union, not an append: a chain re-exchanged any number of
            // times carries `on_behalf_of` once (ADR 0036 §6.2).
            Self::OnBehalfOf {
                subject_methods, ..
            } => subject_methods
                .iter()
                .cloned()
                .chain(once("on_behalf_of".to_string()))
                .collect(),
            Self::Password => once("password".to_string()).collect(),
            Self::ServiceGrant { .. } => once("service_grant".to_string()).collect(),
            Self::ServiceClient { .. } => once("service_client".to_string()).collect(),
            Self::Token(token) => token
                .methods()
                .iter()
                .cloned()
                .chain(once("token".to_string()))
                .collect(),
            Self::Totp => once("totp".to_string()).collect(),
            Self::Trust { .. } => once("trust".to_string()).collect(),
            Self::WasmPlugin { plugin_name, .. } => once(plugin_name.clone()).collect(),
            Self::WebauthN => once("x509".to_string()).collect(),
        }
    }
}

/// OIDC auth context.
#[derive(Builder, Clone, Debug, Default, PartialEq)]
#[builder(build_fn(error = "BuilderError"))]
#[builder(setter(into, strip_option))]
pub struct OidcContext {
    /// Federated IDP id.
    pub idp_id: String,

    /// Federated protocol id.
    pub protocol_id: String,
}

/// Result of the single method Authentication.
#[derive(Builder, Clone, Debug, PartialEq)]
#[builder(build_fn(error = "BuilderError"))]
#[builder(setter(into, strip_option))]
pub struct AuthenticationResult {
    /// Audit IDs already associated with Authentication.
    #[builder(default = "new_audit_id()")]
    pub audit_id: String,

    /// Authorization information extracted from the authentication token.
    ///
    /// Populated when the parent token carries scope and role information
    /// that should be propagated to the new security context. Other
    /// authentication methods _(e.g., SPIFFE, K8s)_ may also produce
    /// authorization context here.
    #[builder(default)]
    pub authorization: Option<AuthzInfo>,

    /// The specific context for THIS factor (e.g., method name, audit IDs).
    pub context: AuthenticationContext,

    /// Authentication expiration.
    #[builder(default)]
    pub expires_at: Option<DateTime<Utc>>,

    /// The identity this provider identified/verified.
    pub principal: PrincipalInfo,

    /// Token restriction rules tied to the authentication.
    #[builder(default)]
    pub token_restriction: Option<TokenRestriction>,
}

pub(super) fn new_audit_id() -> String {
    URL_SAFE_NO_PAD.encode(Uuid::new_v4().as_bytes())
}
