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
//! Mapping ruleset API.
//!
//! OPA input structure for all mapping/ruleset operations:
//! ```text
//! {
//!   "credentials": { ... },
//!   "target": { "mapping": <object-or-null> },
//!   "existing": { "mapping": <object-or-null> }
//! }
//! ```
//!
//! | Operation | `input.target.mapping`       | `input.existing.mapping` |
//! |-----------|------------------------------|--------------------------|
//! | Create    | MappingRuleSetCreate payload | null                     |
//! | Update    | MappingRuleSetUpdate patch   | current ruleset          |
//! | Mutate    | RuleMutations payload        | current ruleset          |
//! | Show      | null                         | current ruleset          |
//! | Delete    | null                         | current ruleset          |
//! | List      | MappingRuleSetListParameters | null                     |

use openstack_keystone_api_types::v4::mapping::{Authorization, MappingRule};
use openstack_keystone_core::auth::ExecutionContext;
use utoipa::OpenApi;
use utoipa_axum::{router::OpenApiRouter, routes};

mod create;
mod delete;
mod list;
mod mutate;
mod show;
mod update;

use crate::api::error::KeystoneApiError;
use crate::keystone::ServiceState;

/// Describe the roles of `rules` as the role store does.
///
/// The request carries a name and a domain next to each role id, and policy
/// decides by them which roles the caller may map. A role that does not exist
/// is left unnamed: policy refuses it to a manager, and the provider rejects
/// it for everyone else.
async fn name_roles(
    state: &ServiceState,
    exec: &ExecutionContext<'_>,
    rules: Vec<&mut MappingRule>,
) -> Result<(), KeystoneApiError> {
    let role_provider = state.provider.get_role_provider();
    for authorization in rules.into_iter().flat_map(|rule| &mut rule.authorizations) {
        let (Authorization::Domain { roles, .. }
        | Authorization::Project { roles, .. }
        | Authorization::System { roles, .. }) = authorization;
        for role in roles {
            let stored = role_provider.get_role(exec, &role.id).await?;
            (role.name, role.domain_id) = stored
                .map(|stored| (stored.name, stored.domain_id))
                .unwrap_or_default();
        }
    }
    Ok(())
}

/// OpenApi specification for the mapping ruleset api.
#[derive(OpenApi)]
#[openapi(
    tags(
        (name="mapping_ruleset", description=r#"Mapping ruleset API.

The unified mapping engine provides a centralized, protocol-blind rules engine for identity federation.
Rulesets map external claims to localized authorization contexts.
        "#),
    )
)]
pub struct ApiDoc;

pub(super) fn openapi_router() -> OpenApiRouter<ServiceState> {
    OpenApiRouter::new()
        .routes(routes!(list::list, create::create))
        .routes(routes!(
            show::show,
            delete::remove,
            update::update,
            mutate::mutate
        ))
}

#[cfg(test)]
mod test_roles {
    use openstack_keystone_api_types::v3::role::RoleRef;
    use openstack_keystone_api_types::v4::mapping::{
        Authorization, IdentityBinding, MappingRule, MatchCriteria,
    };
    use openstack_keystone_core_types::mapping as provider_types;
    use openstack_keystone_core_types::role::Role;

    use crate::role::MockRoleProvider;

    /// A rule that calls the role `rid` whatever its author likes.
    pub(super) fn rule_calling_it_member() -> MappingRule {
        MappingRule {
            name: "rule".into(),
            description: None,
            r#match: MatchCriteria::AllOf(vec![]),
            identity: IdentityBinding {
                identity_mode: None,
                user_name: "user".into(),
                user_id: None,
                user_domain_id: None,
                is_system: false,
            },
            authorizations: vec![Authorization::Domain {
                domain_id: "domain_id".into(),
                roles: vec![RoleRef {
                    id: "rid".into(),
                    name: "member".into(),
                    links: None,
                    domain_id: None,
                }],
            }],
            groups: vec![],
        }
    }

    /// A role store in which `rid` is `admin`.
    pub(super) fn role_store() -> MockRoleProvider {
        let mut mock = MockRoleProvider::default();
        mock.expect_get_role().returning(|_, id| {
            Ok(Some(Role {
                id: id.to_string(),
                name: "admin".into(),
                domain_id: None,
                description: None,
                extra: Default::default(),
                options: Default::default(),
            }))
        });
        mock
    }

    pub(super) fn named_by_the_store(rule: &provider_types::MappingRule) -> bool {
        match &rule.authorizations[..] {
            [provider_types::Authorization::Domain { roles, .. }] => {
                roles[0].name.as_deref() == Some("admin")
            }
            _ => false,
        }
    }
}
