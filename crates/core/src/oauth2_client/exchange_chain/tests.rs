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
#![allow(clippy::unwrap_used)]

use openstack_keystone_core_types::federation::IdentityProvider;
use openstack_keystone_core_types::mapping::resolution::DomainResolutionMode;
use openstack_keystone_core_types::mapping::virtual_user::VirtualUser;
use openstack_keystone_core_types::mapping::{
    Authorization, IdentityBinding, MappingRule, MappingRuleSet, MatchCriteria,
};
use openstack_keystone_core_types::oauth2_client::{
    Audience, OAuth2ClientResource, OAuth2ClientResourceBuilder, OpenStackContext,
};
use openstack_keystone_core_types::resource::{DomainRef, ProjectRef};
use openstack_keystone_core_types::role::{RoleBuilder, RoleRef};

use chrono::Utc;

use super::*;
use crate::federation::MockFederationProvider;
use crate::mapping::MockMappingProvider;
use crate::oauth2_client::MockOauth2ClientProvider;
use crate::provider::{Provider, ProviderBuilder};
use crate::resource::MockResourceProvider;
use crate::role::MockRoleProvider;
use crate::tests::get_mocked_state;

const ISSUER: &str = "https://idp.example";

pub(crate) fn client(grants: Vec<GrantType>, enabled: bool) -> OAuth2ClientResource {
    OAuth2ClientResourceBuilder::default()
        .client_id("client-1")
        .provider_id("provider-1")
        .domain_id("d1")
        .token_endpoint_auth_method("client_secret_post")
        .grant_types(grants)
        .enabled(enabled)
        .created_at(0)
        .updated_at(0)
        .build()
        .unwrap()
}

fn role(id: &str) -> RoleRef {
    RoleRef {
        id: id.into(),
        name: Some(id.into()),
        domain_id: None,
    }
}

fn claims(
    delegation_context: DelegationContext,
    exchange_chain: Option<ExchangeChain>,
    amr: &str,
) -> OpenStackAccessTokenClaims {
    let now = Utc::now().timestamp();
    OpenStackAccessTokenClaims {
        iss: "https://ks.example/v4/oauth2/d1".into(),
        sub: "u1".into(),
        aud: Audience::control_plane(),
        client_id: "client-1".into(),
        exp: now + 600,
        iat: now,
        nbf: now,
        jti: "jti-1".into(),
        keystone_ruleset_version: 7,
        amr: vec![amr.into()],
        token_use: "access".into(),
        delegation_context,
        exchange_chain,
        act: None,
        openstack_context: OpenStackContext {
            user_id: "u1".into(),
            user_name: "alice".into(),
            user_domain_id: Some("d1".into()),
            scope: OpenStackScope::Project {
                project_id: "p1".into(),
                project_domain_id: "d1".into(),
                roles: vec![role("member")],
            },
            roles: vec!["member".into()],
        },
        cnf: None,
        family_id: None,
        scope: None,
    }
}

pub(crate) fn external_claims() -> OpenStackAccessTokenClaims {
    claims(
        DelegationContext::Plain,
        Some(ExchangeChain::ExternalAssertion {
            identity_provider_id: "idp-1".into(),
            issuer: ISSUER.into(),
            subject: "ext-sub".into(),
            assertion_jti: "assertion-1".into(),
            matched_rule_name: "rule".into(),
        }),
        EXTERNAL_ASSERTION_AMR,
    )
}

/// The clients and resources every chain reads.
fn base(client: OAuth2ClientResource) -> (MockOauth2ClientProvider, MockResourceProvider) {
    let mut clients = MockOauth2ClientProvider::default();
    clients
        .expect_get_by_client_id()
        .returning(move |_, _| Ok(Some(client.clone())));
    let mut resource = MockResourceProvider::default();
    resource.expect_get_project_ref().returning(|_, id| {
        Ok(Some(ProjectRef {
            id: id.to_string(),
            domain_id: "d1".into(),
            enabled: true,
            name: "p".into(),
            ..Default::default()
        }))
    });
    resource.expect_get_domain_ref().returning(|_, id| {
        Ok(Some(DomainRef {
            id: id.to_string(),
            name: id.to_string(),
            enabled: true,
        }))
    });
    (clients, resource)
}

pub(crate) struct External {
    pub(crate) idp_id: Option<&'static str>,
    pub(crate) ruleset_version: u128,
    pub(crate) ruleset_enabled: bool,
    pub(crate) user_enabled: bool,
    pub(crate) role_exists: bool,
    pub(crate) rule_name: &'static str,
}

impl Default for External {
    fn default() -> Self {
        Self {
            idp_id: Some("idp-1"),
            ruleset_version: 7,
            ruleset_enabled: true,
            user_enabled: true,
            role_exists: true,
            rule_name: "rule",
        }
    }
}

/// A rule granting `member` on project `p1`.
fn rule(name: &str) -> MappingRule {
    MappingRule {
        name: name.into(),
        description: None,
        r#match: MatchCriteria::AllOf(vec![]),
        identity: IdentityBinding {
            identity_mode: None,
            user_name: "alice".into(),
            user_id: None,
            user_domain_id: None,
            is_system: false,
        },
        authorizations: vec![Authorization::Project {
            project_id: "p1".into(),
            project_domain_id: "d1".into(),
            roles: vec![role("member")],
        }],
        groups: vec![],
    }
}

async fn external_state(setup: External, client: OAuth2ClientResource) -> ServiceState {
    get_mocked_state(None, Some(external_provider(setup, client))).await
}

/// The providers an external assertion chain reads.
pub(crate) fn external_provider(setup: External, client: OAuth2ClientResource) -> ProviderBuilder {
    let (clients, resource) = base(client);
    let mut federation = MockFederationProvider::default();
    federation
        .expect_get_identity_provider_by_issuer()
        .returning(move |_, _, _| {
            Ok(setup.idp_id.map(|id| IdentityProvider {
                id: id.into(),
                enabled: true,
                ..Default::default()
            }))
        });
    let mut mapping = MockMappingProvider::default();
    mapping
        .expect_get_ruleset_by_source()
        .returning(move |_, _, source| {
            Ok(Some(MappingRuleSet {
                mapping_id: "mapping-1".into(),
                domain_id: Some("d1".into()),
                source: source.clone(),
                domain_resolution_mode: DomainResolutionMode::Fixed,
                enabled: setup.ruleset_enabled,
                rules: vec![rule(setup.rule_name)],
                ruleset_version: setup.ruleset_version,
            }))
        });
    mapping.expect_get_virtual_user().returning(move |_, id| {
        Ok(Some(VirtualUser {
            user_id: id.to_string(),
            unique_workload_id: "ext-sub".into(),
            mapping_id: "mapping-1".into(),
            matched_rule_name: "rule".into(),
            domain_id: Some("d1".into()),
            resolved_user_name: "alice".into(),
            is_system: false,
            resolved_group_bindings: vec![],
            authorizations: vec![],
            ruleset_version: 7,
            enabled: setup.user_enabled,
            created_at: 0,
            last_authenticated_at: 0,
        }))
    });
    let mut roles = MockRoleProvider::default();
    roles.expect_get_role().returning(move |_, id| {
        Ok(setup
            .role_exists
            .then(|| RoleBuilder::default().id(id).name(id).build().unwrap()))
    });
    Provider::mocked_builder()
        .mock_oauth2_client(clients)
        .mock_resource(resource)
        .mock_role(roles)
        .mock_federation(federation)
        .mock_mapping(mapping)
}

pub(crate) fn exchange_client() -> OAuth2ClientResource {
    client(vec![GrantType::TokenExchange], true)
}

async fn external_live(setup: External) -> bool {
    let state = external_state(setup, exchange_client()).await;
    is_exchange_chain_live(&state, "d1", &external_claims())
        .await
        .unwrap()
}

#[tokio::test]
async fn test_external_chain_live() {
    assert!(external_live(External::default()).await);
}

#[tokio::test]
async fn test_external_chain_ends_with_any_link() {
    for setup in [
        External {
            idp_id: None,
            ..Default::default()
        },
        // The issuer now belongs to another provider.
        External {
            idp_id: Some("idp-2"),
            ..Default::default()
        },
        External {
            ruleset_version: 8,
            ..Default::default()
        },
        External {
            ruleset_enabled: false,
            ..Default::default()
        },
        External {
            user_enabled: false,
            ..Default::default()
        },
        External {
            role_exists: false,
            ..Default::default()
        },
        // The rule that matched is not in the ruleset.
        External {
            rule_name: "other",
            ..Default::default()
        },
    ] {
        assert!(!external_live(setup).await);
    }
}

#[tokio::test]
async fn test_chain_ends_with_the_client_grant() {
    for client in [
        client(vec![GrantType::ClientCredentials], true),
        client(vec![GrantType::TokenExchange], false),
    ] {
        let state = external_state(External::default(), client).await;
        assert!(
            !is_exchange_chain_live(&state, "d1", &external_claims())
                .await
                .unwrap()
        );
    }
}

#[tokio::test]
async fn test_exchanged_token_without_its_chain_is_not_live() {
    let state = get_mocked_state(None, None).await;
    let mut claims = external_claims();
    claims.exchange_chain = None;
    assert!(!is_exchange_chain_live(&state, "d1", &claims).await.unwrap());
    // A chain that contradicts the delegation.
    let mut claims = external_claims();
    claims.delegation_context = DelegationContext::AppCred {
        project_id: "p1".into(),
    };
    assert!(!is_exchange_chain_live(&state, "d1", &claims).await.unwrap());
    // A token that was never exchanged has nothing to check.
    let claims = self::claims(DelegationContext::Plain, None, "client_credentials");
    assert!(is_exchange_chain_live(&state, "d1", &claims).await.unwrap());
}
#[tokio::test]
async fn test_lookup_failure_is_an_error() {
    let mut clients = MockOauth2ClientProvider::default();
    clients.expect_get_by_client_id().returning(|_, _| {
        Err(crate::oauth2_client::Oauth2ClientProviderError::Validation(
            "storage down".into(),
        ))
    });
    let state = get_mocked_state(
        None,
        Some(Provider::mocked_builder().mock_oauth2_client(clients)),
    )
    .await;
    assert!(
        is_exchange_chain_live(&state, "d1", &external_claims())
            .await
            .is_err()
    );
}
