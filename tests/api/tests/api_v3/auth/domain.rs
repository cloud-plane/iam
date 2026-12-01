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

use std::sync::Arc;

use eyre::Result;
use tracing_test::traced_test;
use uuid::Uuid;

use openstack_keystone_api_types::v3::domain::DomainCreateBuilder;
use openstack_keystone_api_types::v3::role::RoleCreateBuilder;
use openstack_keystone_api_types::v3::user::UserCreateBuilder;
use openstack_sdk::{AsyncOpenStack, config::CloudConfig};

use test_api::assignment::grant::add_domain_grant;
use test_api::auth::domain::*;
use test_api::common::get_session_by_user_password;
use test_api::guard::ResourceGuard;
use test_api::identity::user::create_user;
use test_api::resource::domain::create_domain;
use test_api::role::{create_role, delete_role};

#[tokio::test]
#[traced_test]
async fn test_auth_domains_empty_for_user_without_roles() -> Result<()> {
    let tc = Arc::new(AsyncOpenStack::new(&CloudConfig::from_env()?).await?);
    let password = "TestPassword123!";
    let guard = create_user(
        &tc,
        UserCreateBuilder::default()
            .name(format!("usr_{}", Uuid::new_v4().simple()))
            .domain_id("default")
            .enabled(true)
            .password(password)
            .build()?,
    )
    .await?;

    let user_client = get_session_by_user_password(&guard.name, &guard.domain_id, password).await?;
    assert!(list_auth_domains(&user_client).await?.is_empty());

    guard.delete().await?;
    Ok(())
}

/// A user sees exactly the domains it holds a role on, and no others.
#[tokio::test]
#[traced_test]
async fn test_auth_domains_with_domain_role() -> Result<()> {
    let tc = Arc::new(AsyncOpenStack::new(&CloudConfig::from_env()?).await?);
    let password = "TestPassword123!";
    let granted = create_domain(
        &tc,
        DomainCreateBuilder::default()
            .name(format!("dom_{}", Uuid::new_v4().simple()))
            .enabled(true)
            .build()?,
    )
    .await?;
    let other = create_domain(
        &tc,
        DomainCreateBuilder::default()
            .name(format!("dom_{}", Uuid::new_v4().simple()))
            .enabled(true)
            .build()?,
    )
    .await?;
    let role = create_role(
        &tc,
        RoleCreateBuilder::default()
            .name(format!("role_{}", Uuid::new_v4().simple()))
            .build()?,
    )
    .await?;
    let user = create_user(
        &tc,
        UserCreateBuilder::default()
            .name(format!("usr_{}", Uuid::new_v4().simple()))
            .domain_id("default")
            .enabled(true)
            .password(password)
            .build()?,
    )
    .await?;
    add_domain_grant(&tc, &granted.id, &user.id, &role.id).await?;

    let user_client = get_session_by_user_password(&user.name, &user.domain_id, password).await?;
    let domains = list_auth_domains(&user_client).await?;
    assert_eq!(1, domains.len());
    assert_eq!(granted.id, domains[0].id);
    assert_eq!(granted.name, domains[0].name);
    assert!(domains.iter().all(|d| d.id != other.id));

    user.delete().await?;
    delete_role(&tc, &role.id).await?;
    granted.delete().await?;
    other.delete().await?;
    Ok(())
}
