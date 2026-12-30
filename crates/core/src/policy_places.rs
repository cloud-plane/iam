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

//! Roles where the resource sits, for a user's own access token without a
//! scope, loaded for every policy decision.
//!
//! A handler that names where its resource sits (`api::target`) loads the
//! roles itself. For the others [`ScopelessFacts`] reads the domains and
//! projects out of the policy input (`target` and `existing`), resolves the
//! roles of the subject on them and on the system, and passes them as
//! `input.facts`. Every other credential is decided as it was.
//!
//! The places come from the resource the request is about, not from a header:
//! a caller can only name a place by naming a resource in it, and the roles it
//! holds there are resolved live. A place that is not found holds nothing.

use std::collections::BTreeSet;
use std::sync::{Arc, OnceLock, Weak};

use async_trait::async_trait;
use serde_json::Value;

use openstack_keystone_core_types::auth::{AuthenticationContext, ScopeInfo};

use crate::auth::ValidatedSecurityContext;
use crate::keystone::{Service, ServiceState};
use crate::policy::{PolicyEnforcer, PolicyError, PolicyEvaluationResult};
use crate::policy_grants::{Facts, LookupError, Place, load_facts};

/// Most places roles are resolved on for one decision. The rest hold nothing,
/// so the decision can only be narrower.
const MAX_PLACES: usize = 64;

/// Deepest nesting of the policy input that is searched for places.
const MAX_DEPTH: usize = 8;

/// A [`PolicyEnforcer`] that loads the roles of a scopeless access token where
/// the resource of the request sits.
pub struct ScopelessFacts {
    inner: Arc<dyn PolicyEnforcer>,
    state: OnceLock<Weak<Service>>,
}

impl ScopelessFacts {
    /// Wrap `inner`. Until [`Self::bind`] is called nothing is loaded and a
    /// scopeless token holds no role.
    pub fn new(inner: Arc<dyn PolicyEnforcer>) -> Self {
        Self {
            inner,
            state: OnceLock::new(),
        }
    }

    /// Give the enforcer the state to read the assignments with. The state
    /// holds this enforcer, so only a weak reference is kept.
    pub fn bind(&self, state: &ServiceState) {
        // A second call keeps the first state.
        let _ = self.state.set(Arc::downgrade(state));
    }

    fn state(&self) -> Option<ServiceState> {
        self.state.get().and_then(Weak::upgrade)
    }
}

/// A user's own access token that carries no scope.
fn is_scopeless_token(credentials: &ValidatedSecurityContext) -> bool {
    matches!(
        credentials.authentication_context(),
        AuthenticationContext::OAuth2AccessToken { .. }
    ) && credentials
        .authorization()
        .is_none_or(|authz| matches!(authz.scope, ScopeInfo::Unscoped))
}

/// The domains and projects a policy input is about.
///
/// Reads `domain_id`, `project_id` and `tenant_id`, an object under `domain`
/// or `project` with an `id`, and the `scope.domain.id` and `scope.project.id`
/// query keys of a role assignment listing.
pub fn places_in(target: &Value, existing: Option<&Value>) -> Vec<Place> {
    let mut found = BTreeSet::new();
    collect(target, 0, &mut found);
    if let Some(existing) = existing {
        collect(existing, 0, &mut found);
    }
    found.into_iter().take(MAX_PLACES).collect()
}

fn collect(value: &Value, depth: usize, found: &mut BTreeSet<Place>) {
    if depth > MAX_DEPTH {
        return;
    }
    match value {
        Value::Object(map) => {
            for (key, value) in map {
                let id = value.as_str().filter(|id| !id.is_empty());
                match (key.as_str(), id) {
                    ("domain_id" | "scope.domain.id", Some(id)) => {
                        found.insert(Place::Domain(id.to_string()));
                    }
                    ("project_id" | "tenant_id" | "scope.project.id", Some(id)) => {
                        found.insert(Place::Project(id.to_string()));
                    }
                    ("domain", _) => {
                        if let Some(id) = value.get("id").and_then(Value::as_str) {
                            found.insert(Place::Domain(id.to_string()));
                        }
                    }
                    ("project", _) => {
                        if let Some(id) = value.get("id").and_then(Value::as_str) {
                            found.insert(Place::Project(id.to_string()));
                        }
                    }
                    _ => {}
                }
                collect(value, depth + 1, found);
            }
        }
        Value::Array(items) => items
            .iter()
            .for_each(|item| collect(item, depth + 1, found)),
        _ => {}
    }
}

#[async_trait]
impl PolicyEnforcer for ScopelessFacts {
    async fn enforce(
        &self,
        policy_name: &'static str,
        credentials: &ValidatedSecurityContext,
        target: Value,
        existing: Option<Value>,
    ) -> Result<PolicyEvaluationResult, PolicyError> {
        // A policy that reads no facts needs no role lookup.
        if !is_scopeless_token(credentials) || !self.inner.uses_facts(policy_name) {
            return self
                .inner
                .enforce(policy_name, credentials, target, existing)
                .await;
        }
        // Without the state the token holds no role: the decision is refused
        // by the policies rather than made on guessed places.
        let facts = match self.state() {
            Some(state) => {
                let places = places_in(&target, existing.as_ref());
                load_facts(&state, credentials, &places)
                    .await
                    .map_err(|e| match e {
                        LookupError::Policy(e) => e,
                        LookupError::Authentication(e) => PolicyError::Lookup(e.to_string()),
                    })?
            }
            None => Facts::default(),
        };
        self.inner
            .enforce_with_facts(policy_name, credentials, &facts, target, existing)
            .await
    }

    async fn enforce_serialized(
        &self,
        policy_name: &'static str,
        credentials: &ValidatedSecurityContext,
        target: &(dyn erased_serde::Serialize + Send + Sync),
        existing: Option<&(dyn erased_serde::Serialize + Send + Sync)>,
    ) -> Result<PolicyEvaluationResult, PolicyError> {
        if !is_scopeless_token(credentials) {
            return self
                .inner
                .enforce_serialized(policy_name, credentials, target, existing)
                .await;
        }
        let target = serde_json::to_value(target)?;
        let existing = existing.map(serde_json::to_value).transpose()?;
        self.enforce(policy_name, credentials, target, existing)
            .await
    }

    fn uses_facts(&self, policy_name: &str) -> bool {
        self.inner.uses_facts(policy_name)
    }

    async fn enforce_with_facts(
        &self,
        policy_name: &'static str,
        credentials: &ValidatedSecurityContext,
        facts: &Facts,
        target: Value,
        existing: Option<Value>,
    ) -> Result<PolicyEvaluationResult, PolicyError> {
        self.inner
            .enforce_with_facts(policy_name, credentials, facts, target, existing)
            .await
    }

    async fn health_check(&self) -> Result<(), PolicyError> {
        self.inner.health_check().await
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn domains(places: &[Place]) -> Vec<&str> {
        places
            .iter()
            .filter_map(|place| match place {
                Place::Domain(id) => Some(id.as_str()),
                Place::Project(_) => None,
            })
            .collect()
    }

    fn projects(places: &[Place]) -> Vec<&str> {
        places
            .iter()
            .filter_map(|place| match place {
                Place::Project(id) => Some(id.as_str()),
                Place::Domain(_) => None,
            })
            .collect()
    }

    #[test]
    fn test_places_of_a_resource_and_its_parents() {
        let existing = json!({"project": {"id": "p1", "domain_id": "d1"}});
        let places = places_in(&json!({"user": {"domain_id": "d2"}}), Some(&existing));
        assert_eq!(domains(&places), ["d1", "d2"]);
        assert_eq!(projects(&places), ["p1"]);
    }

    #[test]
    fn test_places_of_a_listing_query() {
        let target = json!({"assignment": {"scope.project.id": "p1", "scope.domain.id": "d1"}});
        let places = places_in(&target, None);
        assert_eq!(domains(&places), ["d1"]);
        assert_eq!(projects(&places), ["p1"]);

        let target = json!({"credential": {"project_id": "p9"}, "domain": {"id": "d3"}});
        let places = places_in(&target, None);
        assert_eq!(domains(&places), ["d3"]);
        assert_eq!(projects(&places), ["p9"]);
    }

    #[test]
    fn test_no_place_in_a_global_resource() {
        let target = json!({"region": {"id": "r", "domain_id": null, "project_id": ""}});
        assert!(places_in(&target, None).is_empty());
        assert!(places_in(&Value::Null, None).is_empty());
    }

    #[test]
    fn test_places_are_bounded() {
        let ids: Vec<Value> = (0..200)
            .map(|i| json!({"project_id": format!("p{i:03}")}))
            .collect();
        assert_eq!(places_in(&Value::Array(ids), None).len(), MAX_PLACES);
    }

    #[test]
    fn test_depth_is_bounded() {
        let mut value = json!({"domain_id": "deep"});
        for _ in 0..20 {
            value = json!({ "x": value });
        }
        assert!(places_in(&value, None).is_empty());
    }

    use std::sync::Mutex;

    use cadf::AuditDispatcher;
    use openstack_keystone_config::{Config, ConfigManager};
    use openstack_keystone_core_types::assignment::{
        AssignmentBuilder, AssignmentType, RoleTarget,
    };
    use openstack_keystone_core_types::resource::{Domain, ProjectBuilder};
    use sea_orm::DatabaseConnection;

    use crate::api::tests::{test_fixture_scoped, test_fixture_scopeless};
    use crate::assignment::MockAssignmentProvider;
    use crate::policy::MockPolicy;
    use crate::provider::Provider;
    use crate::resource::MockResourceProvider;

    /// The decorator over a policy mock recording the facts it is given, for a
    /// subject holding `manager` on domain `d1` and nothing else.
    async fn decorated(seen: Arc<Mutex<Vec<Value>>>, bind: bool) -> Arc<ScopelessFacts> {
        let mut assignments = MockAssignmentProvider::default();
        assignments
            .expect_list_user_roles_on_targets()
            .returning(|_, _, targets| {
                Ok(targets
                    .iter()
                    .map(|target| {
                        let held = match target {
                            RoleTarget::Domain(id) if id == "d1" => vec![
                                AssignmentBuilder::default()
                                    .actor_id("uid")
                                    .target_id("d1")
                                    .role_id("manager")
                                    .role_name("manager")
                                    .r#type(AssignmentType::UserDomain)
                                    .inherited(false)
                                    .build()
                                    .unwrap(),
                            ],
                            _ => Vec::new(),
                        };
                        (target.clone(), held)
                    })
                    .collect())
            });
        let mut resources = MockResourceProvider::default();
        resources.expect_list_projects().returning(|_, params| {
            Ok(params
                .ids
                .iter()
                .flatten()
                .map(|id| {
                    ProjectBuilder::default()
                        .id(id.clone())
                        .domain_id("d1")
                        .name(id.clone())
                        .enabled(true)
                        .build()
                        .unwrap()
                })
                .collect())
        });
        resources.expect_list_domains().returning(|_, params| {
            Ok(params
                .ids
                .iter()
                .flatten()
                .map(|id| Domain {
                    id: id.clone(),
                    name: id.clone(),
                    enabled: true,
                    ..Default::default()
                })
                .collect())
        });
        let mut inner = MockPolicy::default();
        inner
            .expect_enforce()
            .returning(|_, _, _, _| Ok(PolicyEvaluationResult::allowed()));
        inner
            .expect_enforce_with_facts()
            .returning(move |_, _, facts, _, _| {
                seen.lock()
                    .unwrap()
                    .push(serde_json::to_value(facts).unwrap());
                Ok(PolicyEvaluationResult::allowed())
            });
        let enforcer = Arc::new(ScopelessFacts::new(Arc::new(inner)));
        let provider = Provider::mocked_builder()
            .mock_assignment(assignments)
            .mock_resource(resources)
            .build()
            .unwrap();
        let state: ServiceState = Arc::new(
            Service::new(
                ConfigManager::not_watched(Config::default()),
                DatabaseConnection::default(),
                provider,
                enforcer.clone(),
                AuditDispatcher::noop(),
                None,
            )
            .await
            .unwrap(),
        );
        if bind {
            enforcer.bind(&state);
        }
        // The state is kept alive by the caller through the enforcer's weak
        // reference only while it is held.
        std::mem::forget(state);
        enforcer
    }

    /// A scopeless token gets the roles it holds where the resource sits, and
    /// none where it does not.
    #[tokio::test]
    async fn test_scopeless_token_gets_roles_where_the_resource_sits() {
        let seen = Arc::default();
        let enforcer = decorated(Arc::clone(&seen), true).await;
        enforcer
            .enforce(
                "identity/project/show",
                &test_fixture_scopeless(),
                Value::Null,
                Some(json!({"project": {"id": "p1", "domain_id": "d1"}})),
            )
            .await
            .unwrap();
        enforcer
            .enforce(
                "identity/project/show",
                &test_fixture_scopeless(),
                Value::Null,
                Some(json!({"project": {"id": "p2", "domain_id": "d2"}})),
            )
            .await
            .unwrap();
        let seen = seen.lock().unwrap();
        assert_eq!(seen[0]["domains"]["d1"], json!(["manager"]));
        assert!(seen[1]["domains"].get("d2").is_none());
        assert!(seen[1]["domains"].get("d1").is_none());
        // Only system roles count anywhere, and the subject holds none.
        assert_eq!(seen[0]["anywhere"], json!([]));
        assert_eq!(seen[0]["global"], json!([]));
    }

    /// Before the state is bound, and for any other credential, nothing is
    /// loaded.
    #[tokio::test]
    async fn test_nothing_is_loaded_without_state_or_for_a_scoped_token() {
        let seen = Arc::default();
        let unbound = decorated(Arc::clone(&seen), false).await;
        unbound
            .enforce(
                "identity/project/show",
                &test_fixture_scopeless(),
                Value::Null,
                Some(json!({"project": {"id": "p1", "domain_id": "d1"}})),
            )
            .await
            .unwrap();
        assert_eq!(seen.lock().unwrap()[0]["domains"], json!({}));

        let seen = Arc::default();
        let bound = decorated(Arc::clone(&seen), true).await;
        bound
            .enforce(
                "identity/project/show",
                &test_fixture_scoped(),
                Value::Null,
                Some(json!({"project": {"id": "p1", "domain_id": "d1"}})),
            )
            .await
            .unwrap();
        // A scoped token goes to the inner enforcer as it is.
        assert!(seen.lock().unwrap().is_empty());
    }
}
