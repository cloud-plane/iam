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
//! # OAuth2/OIDC provider configuration (ADR 0026)
//!
//! Phase 1 scope only: the per-domain signing-key algorithm and rotation
//! cadence for the `GET /v4/oauth2/{domain_id}/jwks` cryptographic engine.
//! Later phases (client registration, scopes, grants) get their own config
//! sections when implemented.
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use validator::Validate;

use crate::pagination::ListLimitConfig;

/// OAuth2 signing algorithm (ADR 0026 §3).
///
/// This same value governs both outbound signing and inbound verification;
/// the two must always match to prevent cross-algorithm signature exploits.
#[derive(Debug, Default, Deserialize, Clone, Copy, PartialEq, Eq)]
pub enum SigningAlgorithm {
    /// ECDSA over P-256, SHA-256. Default per ADR 0026 §3.
    #[default]
    #[serde(rename = "ES256")]
    Es256,
    /// RSA-2048, SHA-256.
    #[serde(rename = "RS256")]
    Rs256,
}

impl std::fmt::Display for SigningAlgorithm {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::Es256 => write!(f, "ES256"),
            Self::Rs256 => write!(f, "RS256"),
        }
    }
}

/// DPoP enforcement mode (RFC 9449, ADR 0043 §1).
///
/// The variants are ordered by strictness: the effective mode of a request is
/// the maximum of the global, domain and client modes.
///
/// The lowercase variant names are also the persisted encoding of the
/// per-domain setting: do not rename or reorder variants without a
/// migration of the stored records.
#[derive(Debug, Default, Deserialize, Serialize, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "lowercase")]
pub enum DpopMode {
    /// Proofs are ignored and tokens are issued as bearer tokens.
    #[default]
    Disabled,
    /// A token is bound to the proof key whenever the client sends a proof.
    Optional,
    /// `/token` rejects requests without a valid proof.
    Required,
}

impl std::fmt::Display for DpopMode {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::Disabled => write!(f, "disabled"),
            Self::Optional => write!(f, "optional"),
            Self::Required => write!(f, "required"),
        }
    }
}

/// OAuth2/OIDC provider configuration.
#[derive(Debug, Deserialize, Clone, Validate)]
pub struct Oauth2Provider {
    /// Serve the OAuth2/OIDC provider endpoints.
    ///
    /// Unset, the provider is enabled exactly when `[distributed_storage]`
    /// is configured, because the client, session and signing-key stores are
    /// Raft-only. Set to `false` the `/v4/oauth2` routes are not mounted
    /// (they answer 404 and are absent from the OpenAPI document), no
    /// OAuth2 janitor is spawned and signing keys are not provisioned for new
    /// domains. Setting `true` without `[distributed_storage]` is a
    /// configuration error.
    #[serde(default)]
    pub enabled: Option<bool>,

    /// Allowlist of domain ids served by the provider. Unset serves every
    /// domain; any request for another domain answers 404. Lets an operator
    /// pilot the provider on a single domain of a multi-tenant deployment.
    #[serde(default)]
    pub enabled_domains: Option<Vec<String>>,

    /// Signing algorithm for per-domain OAuth2 signing keypairs.
    #[serde(default)]
    pub signing_algorithm: SigningAlgorithm,

    /// Days between automatic signing-key rotations. Manual rotation via
    /// `keystone-manage oauth2 signing-key rotate` is always available
    /// regardless of this value.
    #[serde(default = "default_signing_key_rotation_days")]
    #[validate(range(min = 1))]
    pub signing_key_rotation_days: u32,

    /// Argon2id memory cost, in KiB, for `OAuth2Client` confidential-client
    /// secret hashing (ADR 0026 §5). A separate knob set from `[api_key]`
    /// so the two credential classes can be tuned independently.
    #[serde(default = "default_argon2_memory_kib")]
    #[validate(range(min = 1))]
    pub argon2_memory_kib: u32,

    /// Argon2id time cost (iterations) for client secret hashing.
    #[serde(default = "default_argon2_time_cost")]
    #[validate(range(min = 1))]
    pub argon2_time_cost: u32,

    /// Argon2id parallelism (lanes) for client secret hashing.
    #[serde(default = "default_argon2_parallelism")]
    #[validate(range(min = 1))]
    pub argon2_parallelism: u32,

    /// Lifetime, in minutes, of an `access_token` minted at `/token` (ADR
    /// 0026 §4).
    #[serde(default = "default_access_token_lifetime_minutes")]
    #[validate(range(min = 1))]
    pub access_token_lifetime_minutes: u32,

    /// Maximum burst of `/token` requests accepted instantaneously, per
    /// rate-limit key (the presented, unverified `client_id`), before
    /// throttling kicks in (ADR 0026 §7.A). A separate pool from
    /// `[api_key] rate_limit_burst_size` so SCIM ingress and OAuth2 ingress
    /// have independently tunable blast radii.
    #[serde(default = "default_token_rate_limit_burst_size")]
    #[validate(range(min = 1))]
    pub token_rate_limit_burst_size: u32,

    /// Sustained `/token` requests allowed per minute, per rate-limit key,
    /// once the burst allowance is exhausted.
    #[serde(default = "default_token_rate_limit_replenish_per_minute")]
    #[validate(range(min = 1))]
    pub token_rate_limit_replenish_per_minute: u32,

    /// Lifetime, in minutes, of an `id_token` minted at `/token` for the
    /// `authorization_code` grant (ADR 0026 §4). Mirrors
    /// `access_token_lifetime_minutes` per the ADR's default, but kept as
    /// an independent knob since the two tokens serve different consumers.
    #[serde(default = "default_id_token_lifetime_minutes")]
    #[validate(range(min = 1))]
    pub id_token_lifetime_minutes: u32,

    /// Lifetime, in seconds, of an authorization code minted at
    /// `/authorize` before it must be redeemed at `/token` (ADR 0026 §10
    /// Phase 4). Single-use regardless of this TTL.
    #[serde(default = "default_authorization_code_lifetime_seconds")]
    #[validate(range(min = 1))]
    pub authorization_code_lifetime_seconds: u32,

    /// Idle lifetime, in days, of a `refresh_token` family before it must
    /// be re-established via a fresh `authorization_code` grant (ADR 0026
    /// §2). Reset on each successful rotation, but never beyond the
    /// family's absolute lifetime (`refresh_token_absolute_lifetime_days`).
    #[serde(default = "default_refresh_token_lifetime_days")]
    #[validate(range(min = 1))]
    pub refresh_token_lifetime_days: u32,

    /// Absolute lifetime, in days, of a `refresh_token` family measured
    /// from the root issuance. Rotation never extends it: once reached the
    /// family must be re-established via a fresh `authorization_code`
    /// grant, no matter how recently it was rotated.
    #[serde(default = "default_refresh_token_absolute_lifetime_days")]
    #[validate(range(min = 1))]
    pub refresh_token_absolute_lifetime_days: u32,

    /// Grace period, in minutes, during which a `refresh_token` presented
    /// a second time is tolerated as a benign multi-device race rather
    /// than treated as a breach (ADR 0026 §9). `0` disables the grace
    /// period entirely (tightest breach detection).
    #[serde(default = "default_refresh_token_reuse_grace_minutes")]
    #[validate(range(max = 30))]
    pub refresh_token_reuse_grace_minutes: u32,

    /// Lifetime, in minutes, of the pre-authentication browser session
    /// created at `GET /authorize` -- bounds how long a user has to
    /// complete the login + consent sequence before it expires (ADR 0026
    /// §10 Phase 4, §8).
    #[serde(default = "default_pre_auth_session_lifetime_minutes")]
    #[validate(range(min = 1))]
    pub pre_auth_session_lifetime_minutes: u32,

    /// Lifetime, in minutes, of a `device_code`/`user_code` pair minted at
    /// `POST /device_authorization` before the grant expires unclaimed
    /// (RFC 8628 §3.2 `expires_in`, ADR 0026 §7.C).
    #[serde(default = "default_device_code_lifetime_minutes")]
    #[validate(range(min = 1))]
    pub device_code_lifetime_minutes: u32,

    /// Minimum interval, in seconds, between two `/token` polls for the
    /// same `device_code` (RFC 8628 §3.2 `interval`, §3.5 `slow_down`).
    #[serde(default = "default_device_code_poll_interval_seconds")]
    #[validate(range(min = 1))]
    pub device_code_poll_interval_seconds: u32,

    /// Quiet period, in seconds, during which further `/token` polls
    /// presenting a `device_code` that was answered with `invalid_grant` or
    /// `expired_token` are refused with `429` + `Retry-After` before any
    /// storage lookup (ADR 0026 §7.C).
    #[serde(default = "default_device_code_invalid_quiet_period_seconds")]
    #[validate(range(min = 1))]
    pub device_code_invalid_quiet_period_seconds: u32,

    /// Failed `/device` lookups of one `(user_code, client IP)` pair before
    /// exponential backoff (`429` + `Retry-After`) engages (ADR 0026 §7.C).
    #[serde(default = "default_device_user_code_free_failures")]
    #[validate(range(min = 1))]
    pub device_user_code_free_failures: u32,

    /// Failed `/device` lookups from one client IP, across all codes, before
    /// exponential backoff engages. `0` disables the IP-wide backoff, which
    /// is advisable when many users legitimately share one resolved IP (NAT,
    /// or a reverse proxy not listed in `[rate_limit_trusted_proxies]`):
    /// otherwise one client can lock the others out of `/device`.
    #[serde(default = "default_device_ip_free_failures")]
    pub device_ip_free_failures: u32,

    /// Days a revoked (tombstoned) refresh token is retained after its own
    /// `expires_at` before the session janitor purges it. Presenting an
    /// expired token is rejected regardless; retention only keeps the
    /// record for forensics and correlation with the breach audit event.
    /// Refresh tokens that were never revoked are purged shortly after
    /// they expire.
    #[serde(default = "default_revoked_family_retention_days")]
    #[validate(range(min = 1))]
    pub revoked_family_retention_days: u32,

    /// Interval, in seconds, between two sweeps of the OAuth2 session
    /// janitor that purges expired pre-auth sessions, authorization
    /// codes, device grants and refresh tokens.
    #[serde(default = "default_session_janitor_interval_seconds")]
    #[validate(range(min = 1))]
    pub session_janitor_interval_seconds: u32,

    /// `GET /v4/oauth2/{domain_id}/clients` pagination limits.
    #[serde(default)]
    pub list_limit: ListLimitConfig,

    /// Allow the OP to derive its issuer (and the `Secure` cookie attribute)
    /// from the request `Host` / `X-Forwarded-Proto` headers when
    /// `[DEFAULT] public_endpoint` is unset.
    ///
    /// **Development only.** Left `false`, the OP refuses `/authorize`,
    /// `/device_authorization`, `/token` and discovery with `503
    /// server_error` until `public_endpoint` is configured, so a client
    /// cannot choose the `iss` claim, the discovery document or the device
    /// flow `verification_uri` through the `Host` header.
    #[serde(default)]
    pub allow_host_header_issuer: bool,

    /// Directory with operator-supplied page templates (`login.html`,
    /// `consent.html`, `device_entry.html`, `device_result.html`,
    /// `error.html`). A page whose file is absent falls back to the
    /// built-in default. Templates are read once at startup; a restart is
    /// required to pick up changes.
    #[serde(default)]
    pub templates_dir: Option<PathBuf>,

    /// Directory with operator-supplied static assets (stylesheets, logos)
    /// served read-only under `/v4/oauth2/static/`. The route is only
    /// available when this is set; a `style.css` placed here replaces the
    /// built-in default stylesheet.
    #[serde(default)]
    pub static_dir: Option<PathBuf>,

    /// Product name shown in the page title, the logo `alt` text and
    /// the page footer.
    #[serde(default = "default_ui_product_name")]
    pub ui_product_name: String,

    /// Logo shown at the top of every page: an absolute path on this host,
    /// for example `/v4/oauth2/static/logo.svg`. The page CSP only allows
    /// same-origin images, so external URLs are rejected.
    #[serde(default)]
    pub ui_logo_url: Option<String>,

    /// Link to a support page, shown in the page footer.
    #[serde(default)]
    pub ui_support_url: Option<String>,

    /// Link to a privacy policy, shown in the page footer.
    #[serde(default)]
    pub ui_privacy_url: Option<String>,

    /// Link to the terms of service, shown in the page footer.
    #[serde(default)]
    pub ui_terms_url: Option<String>,

    /// Lifetime, in minutes, of the browser single-sign-on session set after
    /// a successful login. While it lasts `/authorize` skips the login
    /// form (`prompt` and `max_age` can still force one).
    #[serde(default = "default_sso_session_lifetime_minutes")]
    #[validate(range(min = 1))]
    pub sso_session_lifetime_minutes: u32,

    /// Most SSO sessions one user may hold at a time. A sign-in beyond the
    /// limit ends the oldest session of that user.
    #[serde(default = "default_sso_max_sessions_per_user")]
    #[validate(range(min = 1))]
    pub sso_max_sessions_per_user: u32,

    /// Also revoke the user's refresh tokens issued to the client when
    /// RP-initiated logout names a client (verified `id_token_hint` or
    /// `client_id`). Refresh tokens of other clients are kept. Access tokens
    /// already issued stay valid until they expire either way.
    #[serde(default)]
    pub logout_revokes_refresh_tokens: bool,

    /// End the upstream identity provider session too when the user signed
    /// in through a federated IdP: after the local logout the browser is sent
    /// to the IdP's `end_session_endpoint` (OIDC RP-Initiated Logout). The
    /// IdP must have `{public_endpoint}/v4/oauth2/{domain_id}/logout/complete`
    /// registered as a post-logout redirect URI. Off by default: the IdP
    /// session may be shared with applications that must stay signed in.
    #[serde(default)]
    pub upstream_logout: bool,

    /// Second-factor (TOTP) attempts allowed on one login before the pending
    /// sign-in is discarded and the user has to start over. Attempts are
    /// counted before the code is checked and are not reset by entering the
    /// password again, but this is a best-effort, per-session limit: the
    /// per-user `[rate_limit_user_auth]` limiter is the primary brute-force
    /// control.
    #[serde(default = "default_mfa_max_attempts")]
    #[validate(range(min = 1, max = 20))]
    pub mfa_max_attempts: u32,

    /// Show the `logo_uri` registered for a client on its login and consent
    /// pages. The browser then fetches that image from the client's host
    /// (allowed by adding `https:` to the CSP `img-src`), which tells that
    /// host who is signing in; off by default.
    #[serde(default)]
    pub ui_show_client_logos: bool,

    /// Locale used when `Accept-Language` matches none of the available
    /// locale bundles.
    #[serde(default = "default_ui_default_locale")]
    pub ui_default_locale: String,

    /// Global DPoP enforcement mode (ADR 0043 §1). It is a floor: a domain
    /// or a client can only raise it. Anything but `disabled` needs
    /// `[mapping] cluster_salt`, which the DPoP nonces are derived from.
    #[serde(default)]
    pub dpop: DpopMode,

    /// Accepted distance, in seconds, of the `iat` of a DPoP proof from the
    /// server time, in both directions. Also the time a proof is remembered
    /// by the replay cache.
    #[serde(default = "default_dpop_proof_lifetime_seconds")]
    #[validate(range(min = 1, max = 600))]
    pub dpop_proof_lifetime_seconds: u32,

    /// Length, in seconds, of one DPoP nonce slot. A nonce stays valid for
    /// the rest of its slot and the whole next one.
    #[serde(default = "default_dpop_nonce_lifetime_seconds")]
    #[validate(range(min = 1))]
    pub dpop_nonce_lifetime_seconds: u32,

    /// Maximum number of live entries of the DPoP replay cache. When it is
    /// full new proofs are rejected rather than evicting older entries.
    #[serde(default = "default_dpop_replay_cache_max_entries")]
    #[validate(range(min = 1))]
    pub dpop_replay_cache_max_entries: u32,

    /// Maximum number of live replay cache entries held for one proof key.
    #[serde(default = "default_dpop_replay_cache_max_entries_per_key")]
    #[validate(range(min = 1))]
    pub dpop_replay_cache_max_entries_per_key: u32,

    /// Maximum number of live entries of the external assertion replay cache
    /// (ADR 0044 §2) of the `local` store. When it is full new assertions are
    /// rejected rather than evicting older entries.
    #[serde(default = "default_assertion_replay_cache_max_entries")]
    #[validate(range(min = 1))]
    pub assertion_replay_cache_max_entries: u32,

    /// Maximum number of live assertion replay entries held for one domain.
    #[serde(default = "default_assertion_replay_cache_max_entries_per_domain")]
    #[validate(range(min = 1))]
    pub assertion_replay_cache_max_entries_per_domain: u32,

    /// Maximum number of live assertion replay entries held for one issuer of
    /// one domain.
    #[serde(default = "default_assertion_replay_cache_max_entries_per_issuer")]
    #[validate(range(min = 1))]
    pub assertion_replay_cache_max_entries_per_issuer: u32,

    /// Fixed, deployment-wide audience every SPIRE JWT-SVID presented as a
    /// `private_key_jwt` client assertion must contain (ADR 0036 §5.1), for
    /// example `keystone-oauth2`. It is the same at every domain's token
    /// endpoint. Unset disables JWT-SVID client authentication: the token
    /// endpoint then refuses every client assertion.
    #[serde(default)]
    pub jwt_svid_audience: Option<String>,

    /// SPIRE trust-domain bundles to verify JWT-SVIDs against, as
    /// `<trust_domain>=<source>` entries where `<source>` is `file:<path>` or
    /// an `https://` URL of the bundle endpoint. An assertion whose `sub`
    /// names another trust domain is refused without any key lookup, and
    /// Keystone's own domain keys are never used to verify it.
    #[serde(default)]
    pub jwt_svid_bundles: Vec<String>,

    /// Optional allowlist of the `iss` claim of JWT-SVIDs. SPIRE sets `iss`
    /// only when the server has `jwt_issuer` configured, so an assertion
    /// without `iss` is accepted; one with `iss` must be listed here when this
    /// list is not empty.
    #[serde(default)]
    pub jwt_svid_issuers: Vec<String>,

    /// Signing algorithms accepted for JWT-SVIDs. Empty means `ES256` and
    /// `RS256`. Only asymmetric algorithms are allowed.
    #[serde(default)]
    pub jwt_svid_algorithms: Vec<String>,

    /// Store of the JWT-SVID client assertion replay check (ADR 0044 §4):
    /// `raft` or `local`. Unset means `raft` when `[distributed_storage]` is
    /// configured and `local` otherwise. An explicit `raft` without Raft
    /// storage is a start-up error, and so is `local` for JWT-SVID assertions
    /// unless `allow_per_node_assertion_replay` is set.
    #[serde(default)]
    pub assertion_replay_store: Option<AssertionReplayStore>,

    /// Accept that a JWT-SVID client assertion can be replayed once on every
    /// node when the replay store is `local`. The operator must state this
    /// explicitly.
    #[serde(default)]
    pub allow_per_node_assertion_replay: bool,

    /// Accept that an external JWT subject token can be replayed once on
    /// every node. The external exchange replay cache is currently node-local.
    #[serde(default)]
    pub allow_per_node_external_assertion_replay: bool,

    /// Upper bound, in seconds, between two fetches of a trust-domain bundle.
    /// The `spiffe_refresh_hint` of the bundle shortens it, never lengthens it.
    #[serde(default = "default_jwt_svid_bundle_refresh_seconds")]
    #[validate(range(min = 30, max = 86400))]
    pub jwt_svid_bundle_refresh_seconds: u32,

    /// How long, in seconds, a cached bundle is still used after its last
    /// successful refresh when the source is unreachable. Past it assertions
    /// are refused (fail closed).
    #[serde(default = "default_jwt_svid_bundle_max_staleness_seconds")]
    #[validate(range(min = 60, max = 604800))]
    pub jwt_svid_bundle_max_staleness_seconds: u32,
}

/// Store of the assertion replay check (ADR 0044 §4).
#[derive(Debug, Default, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum AssertionReplayStore {
    /// One entry set per Keystone process: an assertion can be used once on
    /// each node.
    #[default]
    Local,
    /// Replicated through Raft storage: an assertion is used once per
    /// cluster while its entry is retained.
    Raft,
}

/// Where the JWT-SVID keys of one trust domain come from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JwtSvidBundleSource {
    /// A bundle file kept up to date by the operator (SPIRE agent, a mounted
    /// ConfigMap).
    File(PathBuf),
    /// The `https://` URL of a SPIRE bundle endpoint.
    Url(String),
}

/// A parsed `[oauth2] jwt_svid_bundles` entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JwtSvidBundle {
    /// SPIFFE trust domain name, without scheme.
    pub trust_domain: String,
    /// Key source.
    pub source: JwtSvidBundleSource,
}

fn default_jwt_svid_bundle_refresh_seconds() -> u32 {
    300
}

fn default_jwt_svid_bundle_max_staleness_seconds() -> u32 {
    3600
}

fn default_assertion_replay_cache_max_entries() -> u32 {
    100_000
}

fn default_assertion_replay_cache_max_entries_per_domain() -> u32 {
    10_000
}

fn default_assertion_replay_cache_max_entries_per_issuer() -> u32 {
    10_000
}

fn default_dpop_proof_lifetime_seconds() -> u32 {
    60
}

fn default_dpop_nonce_lifetime_seconds() -> u32 {
    300
}

fn default_dpop_replay_cache_max_entries() -> u32 {
    100_000
}

fn default_dpop_replay_cache_max_entries_per_key() -> u32 {
    256
}

fn default_sso_session_lifetime_minutes() -> u32 {
    480
}

fn default_sso_max_sessions_per_user() -> u32 {
    10
}

fn default_mfa_max_attempts() -> u32 {
    5
}

fn default_ui_product_name() -> String {
    "OpenStack".to_string()
}

fn default_ui_default_locale() -> String {
    "en".to_string()
}

fn default_signing_key_rotation_days() -> u32 {
    90
}

fn default_argon2_memory_kib() -> u32 {
    65536
}

fn default_argon2_time_cost() -> u32 {
    3
}

fn default_argon2_parallelism() -> u32 {
    4
}

fn default_access_token_lifetime_minutes() -> u32 {
    15
}

fn default_token_rate_limit_burst_size() -> u32 {
    10
}

fn default_token_rate_limit_replenish_per_minute() -> u32 {
    60
}

fn default_id_token_lifetime_minutes() -> u32 {
    15
}

fn default_authorization_code_lifetime_seconds() -> u32 {
    60
}

fn default_refresh_token_lifetime_days() -> u32 {
    30
}

fn default_refresh_token_absolute_lifetime_days() -> u32 {
    90
}

fn default_refresh_token_reuse_grace_minutes() -> u32 {
    10
}

fn default_pre_auth_session_lifetime_minutes() -> u32 {
    10
}

fn default_device_code_lifetime_minutes() -> u32 {
    10
}

fn default_device_code_poll_interval_seconds() -> u32 {
    5
}

fn default_device_code_invalid_quiet_period_seconds() -> u32 {
    300
}

fn default_device_user_code_free_failures() -> u32 {
    3
}

fn default_device_ip_free_failures() -> u32 {
    10
}

fn default_revoked_family_retention_days() -> u32 {
    30
}

fn default_session_janitor_interval_seconds() -> u32 {
    300
}

impl Default for Oauth2Provider {
    fn default() -> Self {
        Self {
            enabled: None,
            enabled_domains: None,
            signing_algorithm: SigningAlgorithm::default(),
            signing_key_rotation_days: default_signing_key_rotation_days(),
            argon2_memory_kib: default_argon2_memory_kib(),
            argon2_time_cost: default_argon2_time_cost(),
            argon2_parallelism: default_argon2_parallelism(),
            access_token_lifetime_minutes: default_access_token_lifetime_minutes(),
            token_rate_limit_burst_size: default_token_rate_limit_burst_size(),
            token_rate_limit_replenish_per_minute: default_token_rate_limit_replenish_per_minute(),
            id_token_lifetime_minutes: default_id_token_lifetime_minutes(),
            authorization_code_lifetime_seconds: default_authorization_code_lifetime_seconds(),
            refresh_token_lifetime_days: default_refresh_token_lifetime_days(),
            refresh_token_absolute_lifetime_days: default_refresh_token_absolute_lifetime_days(),
            refresh_token_reuse_grace_minutes: default_refresh_token_reuse_grace_minutes(),
            pre_auth_session_lifetime_minutes: default_pre_auth_session_lifetime_minutes(),
            device_code_lifetime_minutes: default_device_code_lifetime_minutes(),
            device_code_poll_interval_seconds: default_device_code_poll_interval_seconds(),
            device_code_invalid_quiet_period_seconds:
                default_device_code_invalid_quiet_period_seconds(),
            device_user_code_free_failures: default_device_user_code_free_failures(),
            device_ip_free_failures: default_device_ip_free_failures(),
            revoked_family_retention_days: default_revoked_family_retention_days(),
            session_janitor_interval_seconds: default_session_janitor_interval_seconds(),
            list_limit: ListLimitConfig::default(),
            allow_host_header_issuer: false,
            templates_dir: None,
            static_dir: None,
            ui_product_name: default_ui_product_name(),
            ui_logo_url: None,
            ui_support_url: None,
            ui_privacy_url: None,
            ui_terms_url: None,
            sso_max_sessions_per_user: default_sso_max_sessions_per_user(),
            logout_revokes_refresh_tokens: false,
            upstream_logout: false,
            mfa_max_attempts: default_mfa_max_attempts(),
            sso_session_lifetime_minutes: default_sso_session_lifetime_minutes(),
            ui_show_client_logos: false,
            ui_default_locale: default_ui_default_locale(),
            dpop: DpopMode::default(),
            dpop_proof_lifetime_seconds: default_dpop_proof_lifetime_seconds(),
            dpop_nonce_lifetime_seconds: default_dpop_nonce_lifetime_seconds(),
            dpop_replay_cache_max_entries: default_dpop_replay_cache_max_entries(),
            dpop_replay_cache_max_entries_per_key: default_dpop_replay_cache_max_entries_per_key(),
            assertion_replay_cache_max_entries: default_assertion_replay_cache_max_entries(),
            assertion_replay_cache_max_entries_per_domain:
                default_assertion_replay_cache_max_entries_per_domain(),
            assertion_replay_cache_max_entries_per_issuer:
                default_assertion_replay_cache_max_entries_per_issuer(),
            jwt_svid_audience: None,
            jwt_svid_bundles: Vec::new(),
            jwt_svid_issuers: Vec::new(),
            jwt_svid_algorithms: Vec::new(),
            assertion_replay_store: None,
            allow_per_node_assertion_replay: false,
            allow_per_node_external_assertion_replay: false,
            jwt_svid_bundle_refresh_seconds: default_jwt_svid_bundle_refresh_seconds(),
            jwt_svid_bundle_max_staleness_seconds: default_jwt_svid_bundle_max_staleness_seconds(),
        }
    }
}

impl Oauth2Provider {
    /// Resolve the `enabled` switch against the deployment: `raft_configured`
    /// states whether `[distributed_storage]` is configured.
    ///
    /// Fails when the provider is explicitly enabled without Raft storage.
    pub fn resolve_enabled(&self, raft_configured: bool) -> Result<bool, String> {
        match self.enabled {
            Some(true) if !raft_configured => Err(
                "[oauth2] enabled = true requires [distributed_storage]: the OAuth2 client, \
                 session and signing-key stores are Raft-only"
                    .to_string(),
            ),
            Some(enabled) => Ok(enabled),
            None => Ok(raft_configured),
        }
    }

    /// Cross-section check of the DPoP settings: `cluster_salt_configured`
    /// states whether `[mapping] cluster_salt` is set.
    ///
    /// A global mode other than `disabled` needs the salt for the nonces. A
    /// domain or client that turns DPoP on while the global mode is
    /// `disabled` is checked when it is configured (ADR 0043 §1).
    pub fn validate_dpop(&self, cluster_salt_configured: bool) -> Result<(), String> {
        if self.dpop != DpopMode::Disabled && !cluster_salt_configured {
            return Err(format!(
                "[oauth2] dpop = {} requires [mapping] cluster_salt: the DPoP nonces are \
                 derived from it",
                self.dpop
            ));
        }
        if self.dpop_replay_cache_max_entries_per_key > self.dpop_replay_cache_max_entries {
            return Err(
                "[oauth2] dpop_replay_cache_max_entries_per_key must not exceed \
                 dpop_replay_cache_max_entries"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Check that the per-scope assertion replay bounds do not exceed their
    /// totals (ADR 0044 §2): issuer within domain, domain within total.
    pub fn validate_assertion_replay(&self) -> Result<(), String> {
        if self.assertion_replay_cache_max_entries_per_domain
            > self.assertion_replay_cache_max_entries
        {
            return Err(
                "[oauth2] assertion_replay_cache_max_entries_per_domain must not \
                 exceed assertion_replay_cache_max_entries"
                    .to_string(),
            );
        }
        if self.assertion_replay_cache_max_entries_per_issuer
            > self.assertion_replay_cache_max_entries_per_domain
        {
            return Err(
                "[oauth2] assertion_replay_cache_max_entries_per_issuer must not \
                 exceed assertion_replay_cache_max_entries_per_domain"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Parse `jwt_svid_bundles`.
    ///
    /// # Errors
    /// An entry that is not `<trust_domain>=file:<path>` or
    /// `<trust_domain>=https://<url>`, an empty or `/`-containing trust
    /// domain, or a trust domain listed twice.
    pub fn jwt_svid_bundle_sources(&self) -> Result<Vec<JwtSvidBundle>, String> {
        let mut bundles: Vec<JwtSvidBundle> = Vec::new();
        for entry in &self.jwt_svid_bundles {
            // The entry is deliberately not echoed: a URL source may carry
            // credentials and error messages end up in logs.
            let bad = |why: &str| {
                format!(
                    "[oauth2] jwt_svid_bundles entry #{}: {why}",
                    bundles.len() + 1
                )
            };
            let (trust_domain, source) = entry
                .split_once('=')
                .ok_or_else(|| bad("expected `<trust_domain>=<source>`"))?;
            let trust_domain = trust_domain.trim();
            let source = source.trim();
            if trust_domain.is_empty()
                || !trust_domain.chars().all(|c| {
                    c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '-' | '_')
                })
            {
                return Err(bad(
                    "the trust domain must be a bare lowercase name of [a-z0-9.-_]",
                ));
            }
            let source = if let Some(path) = source.strip_prefix("file:") {
                if path.is_empty() {
                    return Err(bad("empty file path"));
                }
                JwtSvidBundleSource::File(PathBuf::from(path))
            } else if let Some(rest) = source
                .strip_prefix("https://")
                .filter(|rest| !rest.is_empty())
            {
                let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
                if authority.is_empty() || authority.contains('@') {
                    return Err(bad("the URL needs a host and must not carry credentials"));
                }
                JwtSvidBundleSource::Url(source.to_string())
            } else {
                return Err(bad("the source must be `file:<path>` or an `https://` URL"));
            };
            if bundles.iter().any(|b| b.trust_domain == trust_domain) {
                return Err(bad("the trust domain is listed twice"));
            }
            bundles.push(JwtSvidBundle {
                trust_domain: trust_domain.to_string(),
                source,
            });
        }
        Ok(bundles)
    }

    /// Cross-section check of the JWT-SVID client authentication settings
    /// (ADR 0036 §5.1): `internal_trust_domains` are the trust domains of the
    /// internal interface, i.e. the deployment's own.
    ///
    /// Bundles need an audience, an audience is not empty or a URL (it is a
    /// fixed name, not a per-endpoint address), every bundle trust domain is
    /// one of the deployment's, and only asymmetric algorithms are named.
    pub fn validate_jwt_svid(&self, internal_trust_domains: &[String]) -> Result<(), String> {
        let bundles = self.jwt_svid_bundle_sources()?;
        match &self.jwt_svid_audience {
            Some(aud) if aud.trim().is_empty() || aud.trim() != aud || aud.contains("://") => {
                return Err(
                    "[oauth2] jwt_svid_audience must be a non-empty name without surrounding \
                     whitespace, not a URL: it is the same at every domain's token endpoint"
                        .to_string(),
                );
            }
            None if !bundles.is_empty() => {
                return Err("[oauth2] jwt_svid_bundles requires jwt_svid_audience".to_string());
            }
            _ => {}
        }
        if self.jwt_svid_audience.is_some() && bundles.is_empty() {
            return Err("[oauth2] jwt_svid_audience requires jwt_svid_bundles".to_string());
        }
        if !bundles.is_empty() && internal_trust_domains.is_empty() {
            return Err(
                "[oauth2] jwt_svid_bundles requires the internal interface to be a \
                 SPIFFE or unix-socket listener with trust domains"
                    .to_string(),
            );
        }
        for bundle in &bundles {
            if !internal_trust_domains.contains(&bundle.trust_domain) {
                return Err(format!(
                    "[oauth2] jwt_svid_bundles trust domain `{}` is not a trust domain of \
                     the internal interface",
                    bundle.trust_domain
                ));
            }
        }
        if self
            .jwt_svid_issuers
            .iter()
            .any(|i| i.trim().is_empty() || i.trim() != i)
        {
            return Err(
                "[oauth2] jwt_svid_issuers must not contain empty entries or \
                 surrounding whitespace"
                    .to_string(),
            );
        }
        if self.jwt_svid_bundle_max_staleness_seconds < self.jwt_svid_bundle_refresh_seconds {
            return Err(
                "[oauth2] jwt_svid_bundle_max_staleness_seconds must not be less than \
                 jwt_svid_bundle_refresh_seconds"
                    .to_string(),
            );
        }
        for (i, alg) in self.jwt_svid_algorithms.iter().enumerate() {
            if self.jwt_svid_algorithms[..i].contains(alg) {
                return Err(format!("[oauth2] jwt_svid_algorithms lists `{alg}` twice"));
            }
            if !matches!(
                alg.as_str(),
                "RS256"
                    | "RS384"
                    | "RS512"
                    | "PS256"
                    | "PS384"
                    | "PS512"
                    | "ES256"
                    | "ES384"
                    | "ES512"
            ) {
                return Err(format!(
                    "[oauth2] jwt_svid_algorithms: `{alg}` is not an accepted asymmetric \
                     algorithm"
                ));
            }
        }
        Ok(())
    }

    /// Resolve the assertion replay store against the deployment
    /// (ADR 0044 §4): `raft_configured` states whether `[distributed_storage]`
    /// is configured.
    ///
    /// # Errors
    /// An explicit `raft` without Raft storage, or `local` with JWT-SVID
    /// assertions enabled and `allow_per_node_assertion_replay` unset.
    pub fn resolve_assertion_replay_store(
        &self,
        raft_configured: bool,
    ) -> Result<AssertionReplayStore, String> {
        let store = match self.assertion_replay_store {
            Some(AssertionReplayStore::Raft) if !raft_configured => {
                return Err("[oauth2] assertion_replay_store = raft requires \
                     [distributed_storage]"
                    .to_string());
            }
            Some(store) => store,
            None if raft_configured => AssertionReplayStore::Raft,
            None => AssertionReplayStore::Local,
        };
        if store == AssertionReplayStore::Local
            && self.jwt_svid_audience.is_some()
            && !self.allow_per_node_assertion_replay
        {
            return Err(
                "[oauth2] JWT-SVID client assertions with a local replay store \
                 can be replayed once on every node: use assertion_replay_store = raft \
                 or set allow_per_node_assertion_replay = true"
                    .to_string(),
            );
        }
        Ok(store)
    }

    /// Whether requests for `domain_id` may be served, per `enabled_domains`.
    pub fn domain_allowed(&self, domain_id: &str) -> bool {
        self.enabled_domains
            .as_ref()
            .is_none_or(|domains| domains.iter().any(|d| d == domain_id))
    }

    /// Check the page customisation settings: the directories must exist and
    /// the branding URLs must be `https://` URLs or absolute paths.
    ///
    /// Called at startup so a typo fails fast instead of silently serving
    /// the default pages.
    pub fn validate_ui(&self) -> Result<(), String> {
        fn check(name: &str, path: &Path) -> Result<(), String> {
            match std::fs::read_dir(path) {
                Ok(_) => Ok(()),
                Err(e) => Err(format!(
                    "[oauth2] {name} `{}` is not a readable directory: {e}",
                    path.display()
                )),
            }
        }
        if let Some(dir) = &self.templates_dir {
            check("templates_dir", dir)?;
        }
        if let Some(dir) = &self.static_dir {
            check("static_dir", dir)?;
        }
        fn is_path(url: &str) -> bool {
            url.starts_with('/') && !url.starts_with("//")
        }
        if let Some(url) = &self.ui_logo_url
            && !is_path(url)
        {
            return Err(format!(
                "[oauth2] ui_logo_url must be an absolute path, got `{url}`"
            ));
        }
        for (name, url) in [
            ("ui_support_url", &self.ui_support_url),
            ("ui_privacy_url", &self.ui_privacy_url),
            ("ui_terms_url", &self.ui_terms_url),
        ] {
            if let Some(url) = url
                && !(url.starts_with("https://") || is_path(url))
            {
                return Err(format!(
                    "[oauth2] {name} must be an https:// URL or an absolute path, got `{url}`"
                ));
            }
        }
        for (name, url) in [
            ("ui_logo_url", &self.ui_logo_url),
            ("ui_support_url", &self.ui_support_url),
            ("ui_privacy_url", &self.ui_privacy_url),
            ("ui_terms_url", &self.ui_terms_url),
        ] {
            if let Some(url) = url
                && url.chars().any(|c| c == '\\' || c.is_control())
            {
                return Err(format!(
                    "[oauth2] {name} must not contain backslashes or control characters"
                ));
            }
        }
        if self.ui_product_name.trim().is_empty() {
            return Err("[oauth2] ui_product_name must not be empty".to_string());
        }
        if self.ui_default_locale.is_empty()
            || !self
                .ui_default_locale
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '-')
        {
            return Err("[oauth2] ui_default_locale must be a locale tag such as `en`".to_string());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dpop_mode_strictness_order() {
        assert!(DpopMode::Disabled < DpopMode::Optional);
        assert!(DpopMode::Optional < DpopMode::Required);
        assert_eq!(
            DpopMode::Optional.max(DpopMode::Required),
            DpopMode::Required
        );
    }

    #[test]
    fn test_dpop_defaults() {
        let cfg = Oauth2Provider::default();
        assert_eq!(cfg.dpop, DpopMode::Disabled);
        assert_eq!(cfg.dpop_proof_lifetime_seconds, 60);
        assert_eq!(cfg.dpop_nonce_lifetime_seconds, 300);
        assert!(cfg.validate().is_ok());
        assert!(cfg.validate_dpop(false).is_ok());
    }

    #[test]
    fn test_dpop_mode_deserializes_lowercase() {
        let mode: DpopMode = serde_json::from_str("\"required\"").unwrap();
        assert_eq!(mode, DpopMode::Required);
        assert!(serde_json::from_str::<DpopMode>("\"Required\"").is_err());
    }

    #[test]
    fn test_validate_dpop_requires_cluster_salt() {
        let cfg = Oauth2Provider {
            dpop: DpopMode::Optional,
            ..Default::default()
        };
        assert!(
            cfg.validate_dpop(false)
                .unwrap_err()
                .contains("cluster_salt")
        );
        assert!(cfg.validate_dpop(true).is_ok());
    }

    #[test]
    fn test_validate_dpop_per_key_cache_bound() {
        let cfg = Oauth2Provider {
            dpop_replay_cache_max_entries: 10,
            dpop_replay_cache_max_entries_per_key: 11,
            ..Default::default()
        };
        assert!(cfg.validate_dpop(false).is_err());
    }

    fn svid_cfg(bundles: &[&str], audience: Option<&str>) -> Oauth2Provider {
        Oauth2Provider {
            jwt_svid_bundles: bundles.iter().map(|s| (*s).to_string()).collect(),
            jwt_svid_audience: audience.map(str::to_string),
            ..Default::default()
        }
    }

    #[test]
    fn test_jwt_svid_defaults_disabled() {
        let cfg = Oauth2Provider::default();
        assert!(cfg.jwt_svid_audience.is_none());
        assert!(cfg.jwt_svid_bundle_sources().unwrap().is_empty());
        assert!(cfg.validate_jwt_svid(&["td".into()]).is_ok());
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn test_jwt_svid_bundle_sources() {
        let cfg = svid_cfg(
            &[
                "td=file:/var/lib/bundle.json",
                "td2=https://spire.example/bundle",
            ],
            Some("keystone-oauth2"),
        );
        let parsed = cfg.jwt_svid_bundle_sources().unwrap();
        assert_eq!(
            parsed[0].source,
            JwtSvidBundleSource::File("/var/lib/bundle.json".into())
        );
        assert_eq!(
            parsed[1].source,
            JwtSvidBundleSource::Url("https://spire.example/bundle".into())
        );
        for bad in [
            "td",
            "=file:/x",
            "td=file:",
            "td=http://spire.example/bundle",
            "td=/x",
            "spiffe://td=file:/x",
            "t/d=file:/x",
            "Example.org=file:/x",
            "t d=file:/x",
            "td=https://u@host/b",
            "td=https:///path",
            "*=file:/x",
            "td=https://",
        ] {
            assert!(
                svid_cfg(&[bad], Some("a"))
                    .jwt_svid_bundle_sources()
                    .is_err(),
                "{bad}"
            );
        }
        assert!(
            svid_cfg(&["td=file:/a", "td=file:/b"], Some("a"))
                .jwt_svid_bundle_sources()
                .is_err()
        );
    }

    #[test]
    fn test_validate_jwt_svid() {
        let td = vec!["td".to_string()];
        let ok = svid_cfg(&["td=file:/a"], Some("keystone-oauth2"));
        assert!(ok.validate_jwt_svid(&td).is_ok());
        // Without internal trust domains no bundle can be vouched for.
        assert!(ok.validate_jwt_svid(&[]).is_err());
        assert!(
            svid_cfg(&[], None).validate_jwt_svid(&[]).is_ok(),
            "disabled"
        );
        assert!(
            svid_cfg(&["td=file:/a"], None)
                .validate_jwt_svid(&td)
                .is_err()
        );
        assert!(svid_cfg(&[], Some("a")).validate_jwt_svid(&td).is_err());
        for aud in ["", "  ", " a", "a ", "https://ks.example/v4/oauth2/d/token"] {
            assert!(
                svid_cfg(&["td=file:/a"], Some(aud))
                    .validate_jwt_svid(&td)
                    .is_err(),
                "{aud:?}"
            );
        }
        // A trust domain that is not the deployment's.
        assert!(
            svid_cfg(&["other=file:/a"], Some("a"))
                .validate_jwt_svid(&td)
                .is_err()
        );
        for alg in ["HS256", "none", "es256", "EdDSA"] {
            let cfg = Oauth2Provider {
                jwt_svid_algorithms: vec![alg.into()],
                ..ok.clone()
            };
            assert!(cfg.validate_jwt_svid(&td).is_err(), "{alg}");
        }
        let bad_issuer = Oauth2Provider {
            jwt_svid_issuers: vec![" ".into()],
            ..ok.clone()
        };
        assert!(bad_issuer.validate_jwt_svid(&td).is_err());
        let padded_issuer = Oauth2Provider {
            jwt_svid_issuers: vec![" iss".into()],
            ..ok.clone()
        };
        assert!(padded_issuer.validate_jwt_svid(&td).is_err());
        let dup_alg = Oauth2Provider {
            jwt_svid_algorithms: vec!["ES256".into(), "ES256".into()],
            ..ok.clone()
        };
        assert!(dup_alg.validate_jwt_svid(&td).is_err());
        let es512 = Oauth2Provider {
            jwt_svid_algorithms: vec!["ES512".into()],
            ..ok.clone()
        };
        assert!(es512.validate_jwt_svid(&td).is_ok());
        let stale_before_refresh = Oauth2Provider {
            jwt_svid_bundle_refresh_seconds: 3600,
            jwt_svid_bundle_max_staleness_seconds: 600,
            ..ok.clone()
        };
        assert!(stale_before_refresh.validate_jwt_svid(&td).is_err());
    }

    #[test]
    fn test_jwt_svid_bundle_error_hides_credentials() {
        let cfg = svid_cfg(&["td=https://bot:s3cret@spire.example/bundle"], Some("a"));
        let err = cfg.jwt_svid_bundle_sources().unwrap_err();
        assert!(!err.contains("s3cret"), "{err}");
        let cfg = svid_cfg(&["td=file:/a", "td=https://u:s3cret@h/b"], Some("a"));
        assert!(
            !cfg.jwt_svid_bundle_sources()
                .unwrap_err()
                .contains("s3cret")
        );
    }

    #[test]
    fn test_resolve_assertion_replay_store() {
        use AssertionReplayStore::{Local, Raft};
        let off = Oauth2Provider::default();
        // JWT-SVID off: the choice is free, the default follows Raft.
        assert_eq!(off.resolve_assertion_replay_store(true).unwrap(), Raft);
        assert_eq!(off.resolve_assertion_replay_store(false).unwrap(), Local);
        let on = svid_cfg(&["td=file:/a"], Some("keystone-oauth2"));
        assert_eq!(on.resolve_assertion_replay_store(true).unwrap(), Raft);
        // Local without Raft needs the explicit per-node acknowledgement.
        assert!(on.resolve_assertion_replay_store(false).is_err());
        let ack = Oauth2Provider {
            allow_per_node_assertion_replay: true,
            ..on.clone()
        };
        assert_eq!(ack.resolve_assertion_replay_store(false).unwrap(), Local);
        // An explicit local store, with Raft available, also needs it.
        let explicit_local = Oauth2Provider {
            assertion_replay_store: Some(Local),
            ..on.clone()
        };
        assert!(explicit_local.resolve_assertion_replay_store(true).is_err());
        // An explicit raft without Raft storage never falls back.
        let explicit_raft = Oauth2Provider {
            assertion_replay_store: Some(Raft),
            allow_per_node_assertion_replay: true,
            ..on
        };
        assert!(explicit_raft.resolve_assertion_replay_store(false).is_err());
        assert_eq!(
            explicit_raft.resolve_assertion_replay_store(true).unwrap(),
            Raft
        );
    }

    #[test]
    fn test_jwt_svid_bundle_timing_ranges() {
        for cfg in [
            Oauth2Provider {
                jwt_svid_bundle_refresh_seconds: 29,
                ..Default::default()
            },
            Oauth2Provider {
                jwt_svid_bundle_max_staleness_seconds: 59,
                ..Default::default()
            },
        ] {
            assert!(cfg.validate().is_err());
        }
    }

    #[test]
    fn test_validate_assertion_replay_bounds() {
        assert!(
            Oauth2Provider::default()
                .validate_assertion_replay()
                .is_ok()
        );
        let per_domain = Oauth2Provider {
            assertion_replay_cache_max_entries: 10,
            assertion_replay_cache_max_entries_per_domain: 11,
            assertion_replay_cache_max_entries_per_issuer: 5,
            ..Default::default()
        };
        assert!(per_domain.validate_assertion_replay().is_err());
        let per_issuer = Oauth2Provider {
            assertion_replay_cache_max_entries: 10,
            assertion_replay_cache_max_entries_per_domain: 5,
            assertion_replay_cache_max_entries_per_issuer: 6,
            ..Default::default()
        };
        assert!(per_issuer.validate_assertion_replay().is_err());
        let zero = Oauth2Provider {
            assertion_replay_cache_max_entries: 0,
            ..Default::default()
        };
        assert!(zero.validate().is_err());
    }

    #[test]
    fn test_validate_rejects_zero_access_token_lifetime() {
        let cfg = Oauth2Provider {
            access_token_lifetime_minutes: 0,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn test_validate_rejects_bad_dpop_windows() {
        for cfg in [
            Oauth2Provider {
                dpop_proof_lifetime_seconds: 0,
                ..Default::default()
            },
            Oauth2Provider {
                dpop_proof_lifetime_seconds: 601,
                ..Default::default()
            },
            Oauth2Provider {
                dpop_nonce_lifetime_seconds: 0,
                ..Default::default()
            },
            Oauth2Provider {
                dpop_replay_cache_max_entries: 0,
                ..Default::default()
            },
        ] {
            assert!(cfg.validate().is_err());
        }
    }

    #[test]
    fn test_default() {
        let cfg = Oauth2Provider::default();
        assert_eq!(cfg.signing_algorithm, SigningAlgorithm::Es256);
        assert_eq!(cfg.signing_key_rotation_days, 90);
        assert_eq!(cfg.access_token_lifetime_minutes, 15);
        assert_eq!(cfg.token_rate_limit_burst_size, 10);
        assert_eq!(cfg.token_rate_limit_replenish_per_minute, 60);
        assert_eq!(cfg.id_token_lifetime_minutes, 15);
        assert_eq!(cfg.authorization_code_lifetime_seconds, 60);
        assert_eq!(cfg.refresh_token_lifetime_days, 30);
        assert_eq!(cfg.refresh_token_absolute_lifetime_days, 90);
        assert_eq!(cfg.refresh_token_reuse_grace_minutes, 10);
        assert_eq!(cfg.pre_auth_session_lifetime_minutes, 10);
        assert_eq!(cfg.sso_session_lifetime_minutes, 480);
        assert_eq!(cfg.device_code_lifetime_minutes, 10);
        assert_eq!(cfg.device_code_poll_interval_seconds, 5);
        assert_eq!(cfg.device_code_invalid_quiet_period_seconds, 300);
        assert_eq!(cfg.device_user_code_free_failures, 3);
        assert_eq!(cfg.device_ip_free_failures, 10);
        assert_eq!(cfg.revoked_family_retention_days, 30);
        assert_eq!(cfg.session_janitor_interval_seconds, 300);
        assert!(!cfg.allow_host_header_issuer);
        assert!(cfg.validate().is_ok());
    }

    #[test]
    fn test_validate_rejects_refresh_token_reuse_grace_minutes_over_30() {
        let cfg: Oauth2Provider =
            serde_json::from_str(r#"{"refresh_token_reuse_grace_minutes": 31}"#).unwrap();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn test_validate_rejects_zero_refresh_token_absolute_lifetime_days() {
        let cfg: Oauth2Provider =
            serde_json::from_str(r#"{"refresh_token_absolute_lifetime_days": 0}"#).unwrap();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn test_deserialize_defaults_when_empty() {
        let cfg: Oauth2Provider = serde_json::from_str("{}").unwrap();
        assert_eq!(cfg.signing_algorithm, SigningAlgorithm::Es256);
        assert_eq!(cfg.signing_key_rotation_days, 90);
    }

    #[test]
    fn test_deserialize_rs256_override() {
        let cfg: Oauth2Provider =
            serde_json::from_str(r#"{"signing_algorithm": "RS256"}"#).unwrap();
        assert_eq!(cfg.signing_algorithm, SigningAlgorithm::Rs256);
        assert_eq!(cfg.signing_algorithm.to_string(), "RS256");
    }

    #[test]
    fn test_validate_rejects_zero_rotation_days() {
        let cfg: Oauth2Provider =
            serde_json::from_str(r#"{"signing_key_rotation_days": 0}"#).unwrap();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn test_validate_rejects_zero_janitor_settings() {
        let cfg: Oauth2Provider =
            serde_json::from_str(r#"{"revoked_family_retention_days": 0}"#).unwrap();
        assert!(cfg.validate().is_err());
        let cfg: Oauth2Provider =
            serde_json::from_str(r#"{"session_janitor_interval_seconds": 0}"#).unwrap();
        assert!(cfg.validate().is_err());
    }

    #[test]
    fn test_validate_ui() {
        let cfg = Oauth2Provider::default();
        assert!(cfg.validate_ui().is_ok());

        let dir = std::env::temp_dir();
        let cfg = Oauth2Provider {
            templates_dir: Some(dir.clone()),
            static_dir: Some(dir),
            ..Default::default()
        };
        assert!(cfg.validate_ui().is_ok());

        let cfg = Oauth2Provider {
            static_dir: Some(PathBuf::from("/nonexistent/keystone-static")),
            ..Default::default()
        };
        assert!(cfg.validate_ui().unwrap_err().contains("static_dir"));
    }

    #[test]
    fn test_validate_ui_branding() {
        let cfg = Oauth2Provider::default();
        assert_eq!(cfg.ui_product_name, "OpenStack");
        assert_eq!(cfg.ui_default_locale, "en");
        let ok = Oauth2Provider {
            ui_logo_url: Some("/v4/oauth2/static/logo.svg".into()),
            ui_support_url: Some("https://example.com/help".into()),
            ..Default::default()
        };
        assert!(ok.validate_ui().is_ok());
        for bad in [
            "http://example.com/x",
            "javascript:alert(1)",
            "//evil.example/x",
            "/\\evil.example/x",
        ] {
            let cfg = Oauth2Provider {
                ui_privacy_url: Some(bad.into()),
                ..Default::default()
            };
            assert!(
                cfg.validate_ui().unwrap_err().contains("ui_privacy_url"),
                "{bad}"
            );
        }
        let cfg = Oauth2Provider {
            ui_logo_url: Some("https://example.com/logo.png".into()),
            ..Default::default()
        };
        assert!(cfg.validate_ui().unwrap_err().contains("ui_logo_url"));
        let cfg = Oauth2Provider {
            ui_default_locale: "en us".into(),
            ..Default::default()
        };
        assert!(cfg.validate_ui().is_err());
    }

    #[test]
    fn test_resolve_enabled() {
        let default = Oauth2Provider::default();
        assert_eq!(default.resolve_enabled(true), Ok(true));
        assert_eq!(default.resolve_enabled(false), Ok(false));

        let on = Oauth2Provider {
            enabled: Some(true),
            ..Default::default()
        };
        assert_eq!(on.resolve_enabled(true), Ok(true));
        assert!(on.resolve_enabled(false).unwrap_err().contains("Raft-only"));

        let off = Oauth2Provider {
            enabled: Some(false),
            ..Default::default()
        };
        assert_eq!(off.resolve_enabled(true), Ok(false));
        assert_eq!(off.resolve_enabled(false), Ok(false));
    }

    #[test]
    fn test_domain_allowed() {
        assert!(Oauth2Provider::default().domain_allowed("any"));
        let cfg = Oauth2Provider {
            enabled_domains: Some(vec!["pilot".into()]),
            ..Default::default()
        };
        assert!(cfg.domain_allowed("pilot"));
        assert!(!cfg.domain_allowed("other"));
        let none = Oauth2Provider {
            enabled_domains: Some(vec![]),
            ..Default::default()
        };
        assert!(!none.domain_allowed("pilot"));
    }
}
