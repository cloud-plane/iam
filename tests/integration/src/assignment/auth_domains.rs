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
//! Domains available to scope to (`GET /v3/auth/domains` data path).

use eyre::Result;
use std::collections::BTreeMap;
use tracing_test::traced_test;

use openstack_keystone::keystone::ServiceState;
use openstack_keystone_core::auth::ExecutionContext;
use openstack_keystone_core_types::assignment::*;
use openstack_keystone_core_types::resource::DomainListParametersBuilder;

use crate::common::get_state;
use crate::{create_domain, create_group, create_project, create_role, create_user};

/// Resolve the domains the user can scope to, as the API handler does.
async fn auth_domains(state: &ServiceState, user_id: &str) -> Result<BTreeMap<String, String>> {
    let exec = ExecutionContext::internal(state);
    let ids: std::collections::HashSet<String> = state
        .provider
        .get_assignment_provider()
        .list_role_assignments(
            &exec,
            &RoleAssignmentListParametersBuilder::default()
                .user_id(user_id)
                .effective(true)
                .include_names(false)
                .build()?,
        )
        .await?
        .into_iter()
        .filter(|a| {
            matches!(
                a.r#type,
                AssignmentType::UserDomain | AssignmentType::GroupDomain
            )
        })
        .map(|a| a.target_id)
        .collect();
    if ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    Ok(state
        .provider
        .get_resource_provider()
        .list_domains(
            &exec,
            &DomainListParametersBuilder::default()
                .ids(Some(ids))
                .build()?,
        )
        .await?
        .into_iter()
        .map(|d| (d.id, d.name))
        .collect())
}

#[traced_test]
#[tokio::test]
async fn test_auth_domains() -> Result<()> {
    let (state, _) = get_state().await?;

    let direct = create_domain!(state)?;
    let via_group = create_domain!(state)?;
    let project_only = create_domain!(state)?;
    let unrelated = create_domain!(state)?;
    let project = create_project!(state, project_only.id.clone())?;
    let user = create_user!(state, direct.id.clone())?;
    let group = create_group!(state, direct.id.clone())?;
    let role = create_role!(state)?;

    // Nothing assigned yet.
    assert!(auth_domains(&state, &user.id).await?.is_empty());

    state
        .provider
        .get_identity_provider()
        .add_user_to_group(&ExecutionContext::internal(&state), &user.id, &group.id)
        .await?;
    for assignment in [
        AssignmentCreate::user_domain(&user.id, &direct.id, &role.id, false),
        AssignmentCreate::group_domain(&group.id, &via_group.id, &role.id, false),
        AssignmentCreate::user_project(&user.id, &project.id, &role.id, false),
    ] {
        state
            .provider
            .get_assignment_provider()
            .create_grant(&ExecutionContext::internal(&state), assignment)
            .await?;
    }

    assert_eq!(
        auth_domains(&state, &user.id).await?,
        BTreeMap::from([
            (direct.id.clone(), direct.name.clone()),
            (via_group.id.clone(), via_group.name.clone()),
        ]),
        "names are resolved; direct and group domain grants only; project grants and unrelated domains excluded"
    );
    assert!(
        !auth_domains(&state, &user.id)
            .await?
            .contains_key(&unrelated.id)
    );
    Ok(())
}
