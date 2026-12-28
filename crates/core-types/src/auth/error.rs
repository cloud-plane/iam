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
//! Authentication errors.

use thiserror::Error;

use crate::assignment::AssignmentProviderError;
use crate::error::BuilderError;

#[derive(Error, Debug)]
pub enum AuthenticationError {
    /// Actor has no roles on the target scope.
    #[error("actor has no roles on scope")]
    ActorHasNoRolesOnTarget,

    /// Application Credential has expired.
    #[error("application credential has expired")]
    AuthApplicationCredentialExpired,

    /// Varying principal used in multiple authentication methods.
    #[error("the principal differs between authentication results")]
    AuthnPrincipalMismatch,

    /// Token has expired.
    #[error("token has expired")]
    AuthTokenExpired,

    /// AuthenticationContext is bound to the user not matching the
    /// SecurityContext principal.
    #[error("authorization context bind is not owned by a context principal")]
    AuthzPrincipalMismatch,

    /// Domain is disabled.
    #[error("The domain is disabled.")]
    DomainDisabled(String),

    /// `POST /v3/ec2tokens`: no EC2 credential matches the supplied access
    /// key (ADR 0019 §5).
    #[error("EC2 access key not found")]
    Ec2AccessKeyNotFound,

    /// `POST /v3/ec2tokens` (SigV4 only): the date embedded in the
    /// `X-Amz-Date` header/param does not match the date embedded in the
    /// `Credential` scope.
    #[error("EC2 SigV4 credential scope date does not match the request date")]
    Ec2CredentialScopeDateMismatch,

    /// `POST /v3/ec2tokens`: the supplied signature did not match the
    /// server-generated one (including the boto port-stripping retry).
    #[error("invalid EC2 signature")]
    Ec2SignatureInvalid,

    /// `POST /v3/ec2tokens`: the `credentials` object did not carry a
    /// `signature` to compare against.
    #[error("EC2 signature not supplied")]
    Ec2SignatureMissing,

    /// `POST /v3/ec2tokens`: the replay-prevention timestamp fell outside the
    /// `[credential] auth_ttl` window (CVE-2020-12692).
    #[error("EC2 request timestamp is outside the permitted window")]
    Ec2TimestampExpired,

    /// `POST /v3/ec2tokens`: the replay-prevention timestamp could not be
    /// parsed in the expected format for the detected signature version.
    #[error("EC2 request timestamp is not a valid timestamp: {0}")]
    Ec2TimestampInvalid(String),

    /// `POST /v3/ec2tokens`: the replay-prevention timestamp was absent from
    /// the location mandated for the detected signature version.
    #[error("EC2 request timestamp not supplied")]
    Ec2TimestampMissing,

    /// `POST /v3/ec2tokens`: `SignatureVersion` was not one of `0`/`1`/`2`,
    /// and the request could not be recognised as a v4 (SigV4) request via
    /// the `Authorization` header or `X-Amz-Algorithm` param.
    #[error("unknown EC2 signature version")]
    Ec2UnknownSignatureVersion,

    /// Authorization is forbidden.
    #[error("this action is forbidden")]
    Forbidden,

    /// The authentication methods used do not satisfy the user's multi-factor
    /// authentication rules.
    #[error("the authentication methods used do not satisfy the multi-factor authentication rules")]
    MfaRulesNotSatisfied,

    /// An API Key's mapping resolved to more than one authorization entry.
    /// Per ADR 0021 Invariant 2, an Ephemeral Security Context must operate
    /// under exactly one scope.
    #[error("API key resolved multiple authorizations; only a single scope is permitted")]
    MultipleScopesForbidden,

    /// An API Key's Unified Mapping Engine (ADR 0020) evaluation resolved
    /// zero authorizations. Per ADR 0021 Invariant 1, this MUST fail
    /// authentication rather than produce an unscoped, role-less context
    /// that would push the access decision onto downstream OPA coverage.
    #[error("API key resolved no authorizations")]
    NoAuthorizationsFound,

    /// An API Key's mapping resolved to an authorization other than
    /// `Authorization::Domain`. API Keys are domain-owned machine identities
    /// (ADR 0021 §2), so only a domain-scoped authorization is accepted at
    /// ingress; the write-time prohibition (ADR 0021 §6.C) is
    /// defense-in-depth, not a substitute for this runtime check.
    #[error("only domain scope is accepted for API-Key ingress")]
    NonDomainScopeForbiddenForApiKey,

    /// A dynamic auth plugin token was minted before the currently
    /// configured `valid_since` cutoff for that plugin (ADR 0025 §4).
    #[error("dynamic plugin `{0}` was updated since this token was issued")]
    PluginVersionMismatch(String),

    /// Project is disabled.
    #[error("The project is disabled.")]
    ProjectDisabled(String),

    /// A provider error that occurred during authentication validation.
    ///
    /// The `context` field provides a descriptive label for debugging,
    /// indicating which operation failed (e.g., `"get_user_domain"`,
    /// `"list_project_roles"`).
    #[error("provider error: {source}")]
    Provider {
        /// Source error.
        source: Box<dyn std::error::Error + Send + Sync + 'static>,
        /// Context hint for debugging.
        context: Option<String>,
    },

    /// A role assignment failed to convert to a valid RoleRef.
    #[error("role assignment cannot be converted to a role reference")]
    RoleConversionFailed,

    /// Scope is not allowed with the current SecurityContext.
    #[error("target scope is not allowed with the current authentication context")]
    ScopeNotAllowed,

    /// The security context must be resolved before the use.
    #[error("security context is not resolved")]
    SecurityContextNotResolved,

    /// The service grant is disabled or expired (ADR 0036 §5).
    #[error("service grant {0} is disabled or expired")]
    ServiceGrantDisabled(String),

    /// Structures builder error.
    #[error(transparent)]
    StructBuilder {
        /// The source of the error.
        #[from]
        source: BuilderError,
    },

    /// An API Key's mapping resolved to `Authorization::System`. Per ADR
    /// 0021 Invariant 3, system scope is prohibited at API-Key ingress; the
    /// write-time prohibition (ADR 0021 §6.C) is defense-in-depth, not a
    /// substitute for this runtime check.
    #[error("system scope is forbidden for API-Key ingress")]
    SystemScopeForbiddenForApiKey,

    /// Token missing in the context.
    #[error("validated security context is missing token")]
    TokenNotInContext,

    /// Token renewal is forbidden.
    #[error("Token renewal (getting token from token) is prohibited.")]
    TokenRenewalForbidden,

    /// TOTP authentication (ADR 0019 §3): the submitted passcode did not
    /// match any `type='totp'` credential registered for the resolved user
    /// (including the case where no user or no TOTP credential could be
    /// resolved at all). Deliberately generic, mirroring
    /// `UserNameOrPasswordWrong`, to avoid leaking which lookup failed.
    #[error("invalid TOTP passcode")]
    TotpPasscodeInvalid,

    /// The trustor domain is disabled.
    #[error("trustor domain disabled")]
    TrustorDomainDisabled,

    /// Trusts can only be consumed by regular users.
    #[error("use of trusts by not a regular user is not supported")]
    TrustorPrincipalUseNotSupported,

    /// The trustor user is disabled.
    #[error("trustor user disabled")]
    TrustorUserDisabled(String),

    /// Unauthorized.
    #[error("The request you have made requires authentication.")]
    Unauthorized,

    /// User is disabled.
    #[error("The account is disabled for user: {0}")]
    UserDisabled(String),

    /// The user domain is disabled.
    #[error("user domain disabled")]
    UserDomainDisabled,

    /// User is locked due to the multiple failed attempts.
    #[error("The account is temporarily disabled for user: {0}")]
    UserLocked(String),

    /// User name password combination is wrong.
    #[error("wrong username or password")]
    UserNameOrPasswordWrong,

    /// User password is expired.
    #[error("The password is expired for user: {0}")]
    UserPasswordExpired(String),

    /// A validation error from the validator crate.
    #[error("validation error: {0}")]
    Validation(#[from] validator::ValidationError),
}

impl From<AssignmentProviderError> for AuthenticationError {
    fn from(e: AssignmentProviderError) -> Self {
        AuthenticationError::Provider {
            source: Box::new(e),
            context: None,
        }
    }
}
