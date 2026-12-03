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
//! # Domains seen through the project API
//!
//! A domain is a project acting as a domain (`is_domain=true`): the project
//! endpoints address the same entity as the domain endpoints do. This module
//! converts between both views.

use openstack_keystone_core::auth::ExecutionContext;
use openstack_keystone_core_types::resource::{
    Domain, DomainCreate, DomainUpdate, Project as ProviderProject, ProjectCreate, ProjectUpdate,
};

use crate::api::error::KeystoneApiError;
use crate::keystone::ServiceState;

/// The domain to create for a project create request with `is_domain=true`.
pub(super) fn create_params(project: ProjectCreate) -> DomainCreate {
    DomainCreate {
        description: project.description,
        enabled: project.enabled,
        extra: project.extra,
        id: None,
        name: project.name,
        options: project.options,
    }
}

/// The domain update for a project update request.
pub(super) fn update_params(project: ProjectUpdate) -> DomainUpdate {
    DomainUpdate {
        description: project.description,
        enabled: project.enabled,
        extra: project.extra,
        name: project.name,
        options: project.options,
    }
}

/// The entity a project ID addresses: a project or a domain.
pub(super) enum ExistingEntity {
    Project(ProviderProject),
    Domain(Domain),
}

/// Find the project or, if there is none, the domain of that ID.
pub(super) async fn get_project_or_domain(
    state: &ServiceState,
    ctx: &ExecutionContext<'_>,
    id: &str,
) -> Result<Option<ExistingEntity>, KeystoneApiError> {
    let resource = state.provider.get_resource_provider();
    if let Some(project) = resource.get_project(ctx, id).await? {
        return Ok(Some(ExistingEntity::Project(project)));
    }
    Ok(resource
        .get_domain(ctx, id)
        .await?
        .map(ExistingEntity::Domain))
}
