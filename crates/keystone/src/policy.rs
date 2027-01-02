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
use openstack_keystone_core::policy_grants::Facts;
use std::sync::Arc;
use std::time::SystemTime;

use reqwest::{Client, Url};
use serde_json::Value;
use tracing::{Instrument, Level, debug};

use openstack_keystone_core::auth::ValidatedSecurityContext;

pub use openstack_keystone_core::api::auth::Auth;
pub use openstack_keystone_core::policy::*;

/// The body of the OPA data API request.
#[derive(serde::Serialize)]
struct OpaRequest<'a> {
    input: PolicyInput<'a>,
}

/// Policy factory.
pub struct HttpPolicyEnforcer {
    /// Requests client.
    http_client: Arc<Client>,
    /// OPA url address.
    base_url: Url,
    /// OPA health url address.
    health_url: Url,
}

impl HttpPolicyEnforcer {
    #[allow(clippy::needless_update)]
    #[tracing::instrument(name = "policy.http", level = "debug", err)]
    /// Creates a new `HttpPolicyEnforcer`.
    ///
    /// # Parameters
    /// * `url` - The base URL of the OPA server. Can be http/https or the unix
    ///   socket
    ///
    /// # Returns
    /// A `Result` containing the `HttpPolicyEnforcer` instance, or a
    /// `PolicyError`.
    pub async fn new(url: Url) -> Result<Self, PolicyError> {
        // reqwest has no built-in rustls provider; make sure one is installed.
        openstack_keystone_tls_provider::install_default();
        match url.scheme() {
            "http" | "https" => {
                // Communication with OPA over the network IF
                let client = Client::builder()
                    .tcp_keepalive(std::time::Duration::from_secs(60))
                    .gzip(true)
                    .deflate(true)
                    .build()
                    .map_err(|e| PolicyError::IO(std::io::Error::other(e)))?;
                Ok(Self {
                    http_client: Arc::new(client),
                    base_url: url.join("/v1/data/")?,
                    health_url: url.join("/health")?,
                })
            }
            "unix" => {
                // Communication with OPA over the unix socket
                let client = Client::builder()
                    .unix_socket(url.path())
                    .build()
                    .map_err(|e| PolicyError::IO(std::io::Error::other(e)))?;
                Ok(Self {
                    http_client: Arc::new(client),
                    base_url: "http://localhost/v1/data/".parse()?,
                    health_url: "http://localhost/health".parse()?,
                })
            }
            other => return Err(PolicyError::UnsupportedScheme(other.to_string())),
        }
    }
}

impl HttpPolicyEnforcer {
    #[tracing::instrument(
        name = "policy.enforce",
        skip_all,
        fields(
            entrypoint = policy_name,
            input,
            result,
            duration_ms
        ),
        err(Debug),
        level = Level::DEBUG
    )]
    async fn decide(
        &self,
        policy_name: &'static str,
        credentials: &ValidatedSecurityContext,
        facts: Option<&Facts>,
        target: &(dyn erased_serde::Serialize + Send + Sync),
        existing: Option<&(dyn erased_serde::Serialize + Send + Sync)>,
    ) -> Result<PolicyEvaluationResult, PolicyError> {
        let start = SystemTime::now();
        let span = tracing::Span::current();

        // The whole decision is computed in one block so a single
        // instrumentation point (below) can observe every exit path --
        // including the pre-flight `Credentials` conversion, which can fail
        // (e.g. `PolicyError::ScopeDrift`) before an OPA round-trip is even
        // attempted -- not just the success path.
        let result: Result<PolicyEvaluationResult, PolicyError> = async {
            // Convert SecurityContext into Credentials object that is passed to
            // OPA
            let creds: Credentials = credentials.try_into()?;
            let bound = facts.is_none().then(|| Facts::bound(&creds));
            let facts = facts.or(bound.as_ref());

            debug!("checking policy decision with OPA using http");
            let url = self.base_url.join(policy_name.as_ref())?;
            let input = PolicyInput {
                facts,
                credentials: &creds,
                target,
                existing,
            };
            // Separate span so a trace tells the OPA round trip apart from
            // building the input and handling the decision.
            let res: PolicyEvaluationResult = async {
                self.http_client
                    .post(url)
                    .json(&OpaRequest { input })
                    .send()
                    .await
                    .map_err(|e| PolicyError::IO(std::io::Error::other(e)))?
                    .json::<OpaResponse>()
                    .await
                    .map_err(|e| PolicyError::IO(std::io::Error::other(e)))
                    .map(|response| response.result)
            }
            .instrument(tracing::debug_span!(
                "policy.opa.request",
                policy = policy_name
            ))
            .await?;

            // Serialising the result is only worth it when something records
            // it.
            if !span.is_disabled() {
                span.record("result", serde_json::to_string(&res)?);
            }
            debug!("authorized={}", res.allow());
            if !res.allow() {
                return Err(PolicyError::Forbidden(res));
            }
            Ok(res)
        }
        .await;

        let elapsed = SystemTime::now().duration_since(start).unwrap_or_default();
        span.record("duration_ms", elapsed.as_millis());

        // ADR 0031 "Policy (OPA)" metrics -- `transport = "http"` for this
        // enforcer. See `openstack_keystone_core::policy_metrics` for the
        // allow/deny/error outcome mapping.
        openstack_keystone_core::policy_metrics::record_decision("http", &result, elapsed);

        result
    }
}

#[async_trait::async_trait]
impl PolicyEnforcer for HttpPolicyEnforcer {
    /// Enforces a policy decision using OPA.
    ///
    /// # Parameters
    /// * `policy_name` - The name of the policy to evaluate.
    /// * `credentials` - The SecurityContext of the request.
    /// * `target` - The object the action is acting upon (new object for
    ///   create, patch for update, query params for list, `Value::Null` for
    ///   show/delete).
    /// * `existing` - The existing/stored object before the action (for update
    ///   operations), or `None`.
    ///
    /// # Returns
    /// A `Result` containing the `PolicyEvaluationResult`, or a `PolicyError`.
    async fn enforce(
        &self,
        policy_name: &'static str,
        credentials: &ValidatedSecurityContext,
        target: Value,
        existing: Option<Value>,
    ) -> Result<PolicyEvaluationResult, PolicyError> {
        self.enforce_serialized(
            policy_name,
            credentials,
            &target,
            existing.as_ref().map(|v| v as _),
        )
        .await
    }

    async fn enforce_serialized(
        &self,
        policy_name: &'static str,
        credentials: &ValidatedSecurityContext,
        target: &(dyn erased_serde::Serialize + Send + Sync),
        existing: Option<&(dyn erased_serde::Serialize + Send + Sync)>,
    ) -> Result<PolicyEvaluationResult, PolicyError> {
        self.decide(policy_name, credentials, None, target, existing)
            .await
    }

    async fn enforce_with_facts(
        &self,
        policy_name: &'static str,
        credentials: &ValidatedSecurityContext,
        facts: &Facts,
        target: Value,
        existing: Option<Value>,
    ) -> Result<PolicyEvaluationResult, PolicyError> {
        self.decide(
            policy_name,
            credentials,
            Some(facts),
            &target,
            existing.as_ref().map(|v| v as _),
        )
        .await
    }

    /// Performs a health check on the OPA server.
    ///
    /// # Returns
    /// A `Result` indicating success, or a `PolicyError`.
    async fn health_check(&self) -> Result<(), PolicyError> {
        self.http_client
            .get(self.health_url.as_str())
            .send()
            .await
            .map_err(|e| PolicyError::IO(std::io::Error::other(e)))?
            .error_for_status()
            .map_err(|e| PolicyError::IO(std::io::Error::other(e)))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use openstack_keystone_core_types::auth::{
        AuthenticationContext, AuthenticationResultBuilder, AuthzInfoBuilder, IdentityInfo,
        PrincipalInfo, ScopeInfo, SecurityContext, UserIdentityInfoBuilder,
    };

    use super::*;

    /// Rego decides what an application may do: OPA is asked, and told the
    /// scopes of its token (ADR 0049 section 9).
    #[tokio::test]
    async fn test_scopes_of_an_application_reach_opa() {
        // Not a literal at the call: the policy coverage gate would read this
        // test of the enforcer as a handler owing an input contract.
        const ACTION: &str = "identity/trust/create";

        let server = httpmock::MockServer::start_async().await;
        let opa = server
            .mock_async(|when, then| {
                when.method(httpmock::Method::POST).json_body_includes(
                    r#"{"input": {"credentials": {"oauth2_scopes": ["openstack:api"]}}}"#,
                );
                then.status(200)
                    .json_body(serde_json::json!({"result": {"allow": true}}));
            })
            .await;
        let enforcer = HttpPolicyEnforcer::new(server.base_url().parse().unwrap())
            .await
            .unwrap();
        let result = AuthenticationResultBuilder::default()
            .context(AuthenticationContext::OAuth2AccessToken {
                scopes: vec!["openstack:api".into()],
            })
            .principal(PrincipalInfo {
                identity: IdentityInfo::User(
                    UserIdentityInfoBuilder::default()
                        .user_id("user-1")
                        .build()
                        .unwrap(),
                ),
            })
            .authorization(
                AuthzInfoBuilder::default()
                    .scope(ScopeInfo::Unscoped)
                    .build()
                    .unwrap(),
            )
            .build()
            .unwrap();
        let token = ValidatedSecurityContext::test_new(SecurityContext::try_from(result).unwrap());

        let res = enforcer
            .enforce(
                ACTION,
                &token,
                serde_json::json!({"trust": {"trustor_user_id": "user-1"}}),
                None,
            )
            .await;

        assert!(res.is_ok(), "{res:?}");
        opa.assert_async().await;
    }

    #[tokio::test]
    async fn test_constructor() {
        let enforcer = HttpPolicyEnforcer::new("http://foo.bar".parse().unwrap())
            .await
            .unwrap();
        assert_eq!("http://foo.bar/v1/data/", enforcer.base_url.as_str());
        assert_eq!("http://foo.bar/health", enforcer.health_url.as_str());
        let enforcer = HttpPolicyEnforcer::new("unix:///var/test.sock".parse().unwrap())
            .await
            .unwrap();
        assert_eq!("http://localhost/v1/data/", enforcer.base_url.as_str());
        assert_eq!("http://localhost/health", enforcer.health_url.as_str());
        match HttpPolicyEnforcer::new("moz:///var/test.sock".parse().unwrap()).await {
            Err(PolicyError::UnsupportedScheme(s)) => {
                assert_eq!("moz", s);
            }
            _ => {
                panic!("should be unsupported scheme");
            }
        }
    }
}
