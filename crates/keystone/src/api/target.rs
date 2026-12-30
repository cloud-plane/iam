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
//! SPIKE: authorization of handlers that let the policy judge the target of a
//! request (`OpenStack-Target`) instead of binding it as a scope.

use openstack_keystone_core::policy_grants::{LookupError, Place, load_facts};
use serde_json::Value;

use crate::api::error::KeystoneApiError;
use crate::auth::ValidatedSecurityContext;
use crate::keystone::ServiceState;
use openstack_keystone_core_types::auth::RequestTarget;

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
    let facts = load_facts(state, subject, places)
        .await
        .map_err(|e| match e {
            LookupError::Policy(e) => KeystoneApiError::from(e),
            LookupError::Authentication(e) => e.into(),
        })?;
    state
        .policy_enforcer
        .enforce_with_facts(policy, subject, &facts, target, existing)
        .await?;
    Ok(())
}

/// Enforce `policy` on a stored resource owned by `owner`, none when there is
/// no such resource.
///
/// The stored resource says where it sits. The requested target may only agree,
/// which only a caller passing the policy learns. A system target leaves only
/// the system roles.
pub(crate) async fn enforce_existing(
    state: &ServiceState,
    subject: &ValidatedSecurityContext,
    requested: Option<&RequestTarget>,
    owner: Option<Place>,
    policy: &'static str,
    existing: Value,
) -> Result<(), KeystoneApiError> {
    let places: Vec<Place> = match requested {
        Some(RequestTarget::System) => Vec::new(),
        _ => owner.iter().cloned().collect(),
    };
    enforce_at(state, subject, &places, policy, Value::Null, Some(existing)).await?;

    let agrees = match (requested, &owner) {
        (None | Some(RequestTarget::System), _) | (_, None) => true,
        (Some(RequestTarget::Domain(id)), Some(Place::Domain(owner))) => id == owner,
        (Some(RequestTarget::Project(id)), Some(Place::Project(owner))) => id == owner,
        _ => false,
    };
    if !agrees {
        return Err(KeystoneApiError::BadRequest(
            "OpenStack-Target differs from where the resource sits".into(),
        ));
    }
    Ok(())
}
