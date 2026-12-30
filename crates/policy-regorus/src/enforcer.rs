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
//! The [`PolicyEnforcer`] implementation.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;

use arc_swap::ArcSwap;
use serde_json::Value;
use tracing::{Level, debug};

use openstack_keystone_core::auth::ValidatedSecurityContext;
use openstack_keystone_core::policy::{
    Credentials, PolicyEnforcer, PolicyError, PolicyEvaluationResult, PolicyInput, Violation,
};
use openstack_keystone_core::policy_grants::Facts;

use crate::loader::{Entrypoint, PolicySet, RegorusError};

/// Metrics `transport` label of the in-process evaluation.
const TRANSPORT: &str = "embedded";

/// Policy enforcer evaluating the Rego policies in-process with `regorus`.
pub struct RegorusPolicyEnforcer {
    /// Directory the policies are (re)loaded from.
    path: PathBuf,
    /// The compiled policies.
    policies: ArcSwap<PolicySet>,
}

impl RegorusPolicyEnforcer {
    /// Load and compile the policies from the directory.
    ///
    /// Compiling is CPU bound and takes a few hundred milliseconds for the
    /// complete Keystone tree, call it from `spawn_blocking` when used in an
    /// async context that cannot tolerate that.
    pub fn new(path: &Path) -> Result<Self, RegorusError> {
        Ok(Self {
            path: path.to_path_buf(),
            policies: ArcSwap::from_pointee(PolicySet::load(path)?),
        })
    }

    /// Re-read the policy directory and atomically replace the policies.
    ///
    /// On error the previous policies stay active. Keystone calls this on
    /// `SIGHUP`. Compilation is CPU bound, so an async caller must run it in
    /// `spawn_blocking`.
    pub fn reload(&self) -> Result<(), RegorusError> {
        self.policies.store(Arc::new(PolicySet::load(&self.path)?));
        Ok(())
    }

    /// Number of the loaded entrypoints.
    pub fn len(&self) -> usize {
        self.policies.load().len()
    }

    /// The names of the loaded entrypoints (`identity/role/show`), sorted.
    pub fn policy_names(&self) -> Vec<String> {
        let mut names: Vec<String> = self.policies.load().entrypoints.keys().cloned().collect();
        names.sort();
        names
    }

    /// Whether the policy decides on facts. A policy that does not reads no
    /// role, so nothing has to be loaded for it.
    pub fn reads_facts(&self, policy_name: &str) -> bool {
        self.policies
            .load()
            .entrypoints
            .get(policy_name)
            .is_none_or(|e| e.reads_facts)
    }

    /// Whether the policy (`identity/role/show`) is loaded.
    pub fn contains(&self, policy_name: &str) -> bool {
        self.policies.load().contains(policy_name)
    }

    /// Whether there are no loaded entrypoints.
    pub fn is_empty(&self) -> bool {
        self.policies.load().is_empty()
    }

    /// Evaluate the policy for the already built OPA input document.
    ///
    /// The result has the same shape as the package document OPA returns.
    pub fn evaluate(
        &self,
        policy_name: &str,
        input: Value,
    ) -> Result<PolicyEvaluationResult, PolicyError> {
        let set = self.policies.load();
        let ep = set.entrypoints.get(policy_name).ok_or_else(|| {
            PolicyError::IO(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("unknown policy {policy_name}"),
            ))
        })?;
        evaluate_entrypoint(ep, regorus::Value::from(input), true)
    }

    /// Evaluate the policy for the OPA input document given as a JSON string.
    ///
    /// Parses straight into the `regorus` value, without a `serde_json::Value`
    /// tree in between. This is the production path: `violation` is only
    /// evaluated for a denial, since nothing reads it for an allow.
    pub fn evaluate_json(
        &self,
        policy_name: &str,
        input: &str,
    ) -> Result<PolicyEvaluationResult, PolicyError> {
        let set = self.policies.load();
        let ep = set.entrypoints.get(policy_name).ok_or_else(|| {
            PolicyError::IO(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!("unknown policy {policy_name}"),
            ))
        })?;
        let input = regorus::Value::from_json_str(input)
            .map_err(|e| PolicyError::Compilation(eyre_report(e)))?;
        evaluate_entrypoint(ep, input, false)
    }
}

fn eval_rule(
    policy: &regorus::CompiledPolicy,
    input: &regorus::Value,
) -> Result<regorus::Value, PolicyError> {
    policy
        .eval_with_input(input.clone())
        .map_err(|e| PolicyError::Compilation(eyre_report(e)))
}

fn eyre_report(e: impl std::fmt::Display) -> eyre::Report {
    eyre::eyre!("{e}")
}

/// Evaluate the rules of the entrypoint.
///
/// With `violations_on_allow` the `violation` rule is also evaluated for an
/// allow, so the result is the whole package document as OPA returns it
/// (`tools/policy-diff.py` compares that). Without it an allow skips the
/// rule: every `violation` evaluation builds and runs one more engine, and
/// the result of an allowed request is never inspected.
fn evaluate_entrypoint(
    ep: &Entrypoint,
    input: regorus::Value,
    violations_on_allow: bool,
) -> Result<PolicyEvaluationResult, PolicyError> {
    // `allow` is `default false`; anything but an explicit `true` is a deny.
    let allow = matches!(eval_rule(&ep.allow, &input)?, regorus::Value::Bool(true));
    let filters = match &ep.filters {
        Some(p) => match eval_rule(p, &input)? {
            regorus::Value::Undefined | regorus::Value::Null => None,
            v => match serde_json::from_str::<Value>(
                &v.to_json_str()
                    .map_err(|e| PolicyError::Compilation(eyre_report(e)))?,
            )? {
                Value::Object(map) => Some(map),
                // Anything but an object sets nothing: the handler limits
                // the listing to the domain of the caller.
                _ => None,
            },
        },
        None => None,
    };
    let violations = match &ep.violation {
        Some(p) if violations_on_allow || !allow => match eval_rule(p, &input)? {
            regorus::Value::Undefined => None,
            v => {
                let json: Value = serde_json::from_str(
                    &v.to_json_str()
                        .map_err(|e| PolicyError::Compilation(eyre_report(e)))?,
                )?;
                Some(serde_json::from_value::<Vec<Violation>>(json)?)
            }
        },
        _ => None,
    };
    Ok(PolicyEvaluationResult {
        allow,
        filters,
        violations,
    })
}

impl RegorusPolicyEnforcer {
    #[tracing::instrument(
        name = "policy.enforce",
        skip_all,
        fields(entrypoint = policy_name, result, duration_ms),
        err(Debug),
        level = Level::DEBUG
    )]
    fn decide(
        &self,
        policy_name: &'static str,
        credentials: &ValidatedSecurityContext,
        facts: Option<&Facts>,
        target: &(dyn erased_serde::Serialize + Send + Sync),
        existing: Option<&(dyn erased_serde::Serialize + Send + Sync)>,
    ) -> Result<PolicyEvaluationResult, PolicyError> {
        let start = Instant::now();
        let span = tracing::Span::current();

        // Mirrors `HttpPolicyEnforcer::enforce`: the same input document and
        // the same credentials, only the transport differs.
        let result: Result<PolicyEvaluationResult, PolicyError> = (|| {
            let creds: Credentials = credentials.try_into()?;
            let bound = facts.is_none().then(|| Facts::bound(&creds));
            let input = serde_json::to_string(&PolicyInput {
                facts: facts.or(bound.as_ref()),
                credentials: &creds,
                target,
                existing,
            })?;
            debug!("checking policy decision with regorus");
            // Evaluation takes microseconds and is CPU bound: run it inline.
            let res = self.evaluate_json(policy_name, &input)?;
            // Serialising the result is only worth it when something records it.
            if !span.is_disabled() {
                span.record("result", serde_json::to_string(&res)?);
            }
            debug!("authorized={}", res.allow());
            if !res.allow() {
                return Err(PolicyError::Forbidden(res));
            }
            Ok(res)
        })();

        let elapsed = start.elapsed();
        span.record("duration_ms", elapsed.as_millis());
        openstack_keystone_core::policy_metrics::record_decision(TRANSPORT, &result, elapsed);
        result
    }
}

#[async_trait::async_trait]
impl PolicyEnforcer for RegorusPolicyEnforcer {
    fn uses_facts(&self, policy_name: &str) -> bool {
        self.reads_facts(policy_name)
    }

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
    }

    async fn health_check(&self) -> Result<(), PolicyError> {
        if self.is_empty() {
            return Err(PolicyError::Dummy);
        }
        Ok(())
    }
}
