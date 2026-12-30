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

use std::collections::BTreeMap;

use async_trait::async_trait;

use openstack_keystone_core_types::assignment::*;

use crate::assignment::AssignmentProviderError;
use crate::keystone::ServiceState;

#[cfg_attr(test, mockall::automock)]
#[async_trait]
pub trait AssignmentBackend: Send + Sync {
    /// Check assignment grant.
    ///
    /// # Parameters
    /// - `state`: The current service state.
    /// - `params`: The assignment to check.
    ///
    /// # Returns
    /// - `Result<bool, AssignmentProviderError>` - True if grant exists, false
    ///   otherwise, or an error.
    async fn check_grant(
        &self,
        state: &ServiceState,
        params: &Assignment,
    ) -> Result<bool, AssignmentProviderError>;

    /// Create assignment grant.
    ///
    /// # Parameters
    /// - `state`: The current service state.
    /// - `params`: The assignment creation parameters.
    ///
    /// # Returns
    /// - `Result<Assignment, AssignmentProviderError>` - The created assignment
    ///   or an error.
    async fn create_grant(
        &self,
        state: &ServiceState,
        params: AssignmentCreate,
    ) -> Result<Assignment, AssignmentProviderError>;

    /// List Role assignments.
    ///
    /// List role assignments between the actor and the target matching
    /// parameters.
    ///
    /// When listing in effective mode, since the group assignments have been
    /// effectively expanded out into assignments for each user, the group role
    /// assignment entities themselves are not returned in the collection.
    ///
    /// # Parameters
    /// - `state`: The current service state.
    /// - `params`: The parameters for listing assignments.
    ///
    /// # Returns
    /// - `Result<Vec<Assignment>, AssignmentProviderError>` - A list of
    ///   assignments or an error.
    async fn list_assignments(
        &self,
        state: &ServiceState,
        params: &RoleAssignmentListParameters,
    ) -> Result<Vec<Assignment>, AssignmentProviderError>;

    /// The effective roles of the user on each of the targets: what the
    /// effective listing of that target alone gives.
    ///
    /// A driver that can read many targets at once overrides this.
    ///
    /// # Parameters
    /// - `state`: The current service state.
    /// - `user_id`: The ID of the user.
    /// - `targets`: The targets asked about.
    ///
    /// # Returns
    /// - `Result<BTreeMap<RoleTarget, Vec<Assignment>>,
    ///   AssignmentProviderError>` - The assignments per target or an error.
    async fn list_roles_on_targets(
        &self,
        state: &ServiceState,
        user_id: &str,
        targets: &[RoleTarget],
    ) -> Result<BTreeMap<RoleTarget, Vec<Assignment>>, AssignmentProviderError> {
        let mut found = BTreeMap::new();
        for target in targets {
            found.insert(
                target.clone(),
                self.list_assignments(state, &target.effective_listing(user_id))
                    .await?,
            );
        }
        Ok(found)
    }

    /// Revoke assignment grant.
    ///
    /// # Parameters
    /// - `state`: The current service state.
    /// - `params`: The assignment to revoke.
    ///
    /// # Returns
    /// - `Result<(), AssignmentProviderError>` - Ok on success, or an error.
    async fn revoke_grant(
        &self,
        state: &ServiceState,
        params: &Assignment,
    ) -> Result<(), AssignmentProviderError>;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::get_mocked_state;

    /// A driver that only lists, one target at a time.
    struct ListingOnly;

    fn refused<T>() -> Result<T, AssignmentProviderError> {
        Err(AssignmentProviderError::Driver("not used".into()))
    }

    #[async_trait]
    impl AssignmentBackend for ListingOnly {
        async fn check_grant(
            &self,
            _: &ServiceState,
            _: &Assignment,
        ) -> Result<bool, AssignmentProviderError> {
            refused()
        }

        async fn create_grant(
            &self,
            _: &ServiceState,
            _: AssignmentCreate,
        ) -> Result<Assignment, AssignmentProviderError> {
            refused()
        }

        async fn list_assignments(
            &self,
            _: &ServiceState,
            params: &RoleAssignmentListParameters,
        ) -> Result<Vec<Assignment>, AssignmentProviderError> {
            let asked_in_full = params.user_id.as_deref() == Some("u")
                && params.effective == Some(true)
                && params.include_names == Some(true)
                && params.resolve_implied_roles;
            let target = params.project_id.as_ref().or(params.domain_id.as_ref());
            Ok(target
                .filter(|_| asked_in_full)
                .map(|id| {
                    vec![Assignment {
                        actor_id: "u".into(),
                        role_id: format!("on_{id}"),
                        role_name: None,
                        target_id: id.clone(),
                        r#type: AssignmentType::UserProject,
                        inherited: false,
                        implied_via: None,
                    }]
                })
                .unwrap_or_default())
        }

        async fn revoke_grant(
            &self,
            _: &ServiceState,
            _: &Assignment,
        ) -> Result<(), AssignmentProviderError> {
            refused()
        }
    }

    #[tokio::test]
    async fn targets_are_listed_one_by_one_by_default() {
        let state = get_mocked_state(None, None).await;
        let targets = [
            RoleTarget::Project("p".into()),
            RoleTarget::Domain("d".into()),
        ];

        let found = ListingOnly
            .list_roles_on_targets(&state, "u", &targets)
            .await
            .unwrap();

        let roles: Vec<(&RoleTarget, &str)> = found
            .iter()
            .flat_map(|(target, rows)| rows.iter().map(move |a| (target, a.role_id.as_str())))
            .collect();
        assert_eq!(roles, [(&targets[0], "on_p"), (&targets[1], "on_d")]);
    }
}
