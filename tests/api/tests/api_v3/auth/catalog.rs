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

use openstack_keystone_api_types::v3::user::UserCreateBuilder;
use openstack_sdk::{AsyncOpenStack, config::CloudConfig};

use test_api::asserts::assert_forbidden;
use test_api::auth::catalog::*;
use test_api::common::get_session_by_user_password;
use test_api::guard::ResourceGuard;
use test_api::identity::user::create_user;

/// A project-scoped token gets the catalog, and it lists the identity
/// service (tempest `test_catalog_standardization`).
#[tokio::test]
#[traced_test]
async fn test_auth_catalog_project_scoped() -> Result<()> {
    let tc = Arc::new(AsyncOpenStack::new(&CloudConfig::from_env()?).await?);
    let catalog = show_auth_catalog(&tc).await?;
    assert!(
        catalog
            .0
            .iter()
            .any(|s| s.r#type.as_deref() == Some("identity")),
        "identity service missing in {catalog:?}"
    );
    Ok(())
}

/// Like python keystone, an unscoped token is refused (403).
#[tokio::test]
#[traced_test]
async fn test_auth_catalog_unscoped_forbidden() -> Result<()> {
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
    assert_forbidden(
        show_auth_catalog(&user_client).await,
        "unscoped token must not get the catalog",
    );

    guard.delete().await?;
    Ok(())
}
