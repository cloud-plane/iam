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
//! Authorization of handlers that let the policy judge the target of a
//! request (`OpenStack-Target`) instead of binding it as a scope.

use openstack_keystone_core::policy_grants::{Facts, LookupError, Place, load_facts};
use serde_json::Value;

use crate::api::error::KeystoneApiError;
use crate::auth::ValidatedSecurityContext;
use crate::keystone::ServiceState;
use openstack_keystone_core_types::auth::RequestTarget;

/// The roles the subject holds on the system and at `places`.
pub(crate) async fn facts_at(
    state: &ServiceState,
    subject: &ValidatedSecurityContext,
    places: &[Place],
) -> Result<Facts, KeystoneApiError> {
    load_facts(state, subject, places)
        .await
        .map_err(|e| match e {
            LookupError::Policy(e) => KeystoneApiError::from(e),
            LookupError::Authentication(e) => e.into(),
        })
}

/// Enforce `policy` on the roles the subject holds on the system and at
/// `places`.
pub(crate) async fn enforce_at(
    state: &ServiceState,
    subject: &ValidatedSecurityContext,
    places: &[Place],
    policy: &'static str,
    target: Value,
    existing: Option<Value>,
) -> Result<(), KeystoneApiError> {
    let facts = facts_at(state, subject, places).await?;
    state
        .policy_enforcer
        .enforce_with_facts(policy, subject, &facts, target, existing)
        .await?;
    Ok(())
}

/// Enforce `policy` on a resource sitting at `places`, such as a project and
/// its domain. None when that is unknown, as for a missing resource.
///
/// The resource says where it sits. The requested target may only agree, which
/// only a caller passing the policy learns. A system target leaves only the
/// system roles.
pub(crate) async fn enforce_placed(
    state: &ServiceState,
    subject: &ValidatedSecurityContext,
    requested: Option<&RequestTarget>,
    places: &[Place],
    policy: &'static str,
    target: Value,
    existing: Option<Value>,
) -> Result<(), KeystoneApiError> {
    let loaded = match requested {
        Some(RequestTarget::System) => &[Place::System],
        _ => places,
    };
    enforce_at(state, subject, loaded, policy, target, existing).await?;

    let agrees = match requested {
        None | Some(RequestTarget::System) => true,
        Some(RequestTarget::Domain(id)) => {
            places.is_empty() || places.contains(&Place::Domain(id.clone()))
        }
        Some(RequestTarget::Project(id)) => {
            places.is_empty() || places.contains(&Place::Project(id.clone()))
        }
    };
    if !agrees {
        return Err(KeystoneApiError::BadRequest(
            "OpenStack-Target differs from where the resource sits".into(),
        ));
    }
    Ok(())
}

/// Enforce `policy` on a stored resource owned by `owner`, see
/// [`enforce_placed`].
pub(crate) async fn enforce_existing(
    state: &ServiceState,
    subject: &ValidatedSecurityContext,
    requested: Option<&RequestTarget>,
    owner: Option<Place>,
    policy: &'static str,
    existing: Value,
) -> Result<(), KeystoneApiError> {
    let places: Vec<Place> = owner.into_iter().collect();
    enforce_placed(
        state,
        subject,
        requested,
        &places,
        policy,
        Value::Null,
        Some(existing),
    )
    .await
}

/// Apply the requested target to a listing of resources that belong to a
/// domain, and tell where the listed resources sit.
///
/// `target` names the parent of the listed resources, so it becomes the domain
/// filter: what the policy allows for the domain must be what is listed.
/// `noun` names the resources in the refusal.
pub(crate) fn apply_domain_target(
    target: Option<&RequestTarget>,
    domain_id: &mut Option<String>,
    noun: &str,
) -> Result<Vec<Place>, KeystoneApiError> {
    let refused = |msg: String| Err(KeystoneApiError::BadRequest(msg));
    Ok(match target {
        Some(RequestTarget::Project(_)) => {
            return refused(format!("{noun} belong to a domain, not to a project"));
        }
        Some(RequestTarget::Domain(id)) => {
            if domain_id.as_ref().is_some_and(|domain| domain != id) {
                return refused("domain_id differs from OpenStack-Target".into());
            }
            *domain_id = Some(id.clone());
            vec![Place::Domain(id.clone())]
        }
        // Only the system counts for a global query.
        Some(RequestTarget::System) => vec![Place::System],
        None => domain_id.iter().cloned().map(Place::Domain).collect(),
    })
}

/// Refuse a target below the system, for a request on global resources or on a
/// listing that cannot be narrowed to it.
pub(crate) fn require_system(requested: Option<&RequestTarget>) -> Result<(), KeystoneApiError> {
    match requested {
        None | Some(RequestTarget::System) => Ok(()),
        Some(_) => Err(KeystoneApiError::BadRequest(
            "only the system can be the OpenStack-Target of this request".into(),
        )),
    }
}

#[cfg(test)]
pub(crate) mod testing {
    //! A scope-less caller holding `member` on the system, `manager` on domain
    //! "d1" and `member` on project "p1" of that domain.
    use std::sync::{Arc, Mutex};

    use axum::Router;
    use axum::body::Body;
    use axum::http::{Request, StatusCode, header};
    use serde_json::{Value, json};
    use tower::ServiceExt;

    use openstack_keystone_core::policy::{MockPolicy, PolicyError, PolicyEvaluationResult};
    use openstack_keystone_core_types::assignment::{
        AssignmentBuilder, AssignmentType, RoleTarget,
    };
    use openstack_keystone_core_types::resource::{Domain, ProjectBuilder};

    use crate::api::tests::{get_state_with_mock_policy, test_fixture_scopeless};
    use crate::assignment::MockAssignmentProvider;
    use crate::keystone::ServiceState;
    use crate::provider::ProviderBuilder;
    use crate::resource::MockResourceProvider;

    /// The facts each policy call was made with.
    pub(crate) type Seen = Arc<Mutex<Vec<Value>>>;

    pub(crate) fn system_only() -> Value {
        json!({"systems": {"all": ["member"]}, "domains": {}, "projects": {}, "anywhere": ["member"], "global": ["member"]})
    }

    /// State answering the role lookup of the caller and recording what the
    /// policy was told. `lookups` is how often roles may be read.
    pub(crate) async fn scopeless_state(
        providers: ProviderBuilder,
        mut assignments: MockAssignmentProvider,
        mut resources: MockResourceProvider,
        lookups: usize,
        allow: bool,
    ) -> (ServiceState, Seen) {
        assignments
            .expect_list_user_roles_on_targets()
            .times(..=lookups)
            .returning(|_, _, targets| {
                let held = |target: &str, role: &str, kind| {
                    AssignmentBuilder::default()
                        .actor_id("uid")
                        .target_id(target)
                        .role_id(role)
                        .role_name(role)
                        .r#type(kind)
                        .inherited(false)
                        .build()
                        .unwrap()
                };
                Ok(targets
                    .iter()
                    .map(|target| {
                        let roles = match target {
                            RoleTarget::System(_) => {
                                vec![held("system", "member", AssignmentType::UserSystem)]
                            }
                            RoleTarget::Domain(id) if id == "d1" => {
                                vec![held("d1", "manager", AssignmentType::UserDomain)]
                            }
                            RoleTarget::Project(id) if id == "p1" => {
                                vec![held("p1", "member", AssignmentType::UserProject)]
                            }
                            _ => Vec::new(),
                        };
                        (target.clone(), roles)
                    })
                    .collect())
            });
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

        let seen = Seen::default();
        let captured = seen.clone();
        let mut policy = MockPolicy::default();
        policy
            .expect_enforce()
            .returning(|_, _, _, _| Err(PolicyError::Dummy));
        policy
            .expect_enforce_with_facts()
            .returning(move |_, _, facts, _, _| {
                captured
                    .lock()
                    .unwrap()
                    .push(serde_json::to_value(facts).unwrap());
                if allow {
                    Ok(PolicyEvaluationResult::allowed())
                } else {
                    Err(PolicyError::Forbidden(PolicyEvaluationResult::forbidden()))
                }
            });
        let state = get_state_with_mock_policy(
            providers
                .mock_assignment(assignments)
                .mock_resource(resources),
            policy,
        )
        .await;
        (state, seen)
    }

    /// Send a request of the scope-less caller naming `target`.
    pub(crate) async fn send(
        router: Router,
        method: &str,
        uri: &str,
        target: Option<&str>,
        body: Option<Value>,
    ) -> StatusCode {
        let mut request = Request::builder()
            .method(method)
            .uri(uri)
            .extension(test_fixture_scopeless());
        if let Some(target) = target {
            request = request.header("OpenStack-Target", target);
        }
        let body = match body {
            Some(body) => {
                request = request.header(header::CONTENT_TYPE, "application/json");
                Body::from(body.to_string())
            }
            None => Body::empty(),
        };
        router
            .oneshot(request.body(body).unwrap())
            .await
            .unwrap()
            .status()
    }
}
